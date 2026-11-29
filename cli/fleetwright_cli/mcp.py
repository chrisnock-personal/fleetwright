"""
fw's Model Context Protocol server: typed tools over JSON-RPC 2.0 on stdio.

MCP's stdio transport is newline-delimited JSON-RPC, so this needs no SDK and
no new dependency. Everything goes through fw's Client (profiles, pinned
certificates, API errors), and the token's role is the boundary: the server
asks /me on each call, and only an operator/admin token can start a run.
A run is always previewed first; start_run takes the preview id, never a
fresh target of its own.
"""

from __future__ import annotations

import json
import secrets
import sys
import time
from dataclasses import dataclass
from typing import Any, Optional, TextIO

from . import __version__
from .client import CLIError, Client
from .main import Resolver, preview_run

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = (PROTOCOL_VERSION, "2025-03-26", "2024-11-05")
PREVIEW_TTL = 900  # seconds; ids are in memory, so a restart also invalidates them
MAX_PREVIEWS = 64
DEFAULT_MAX_EVENTS = 200
MAX_EVENTS = 1000
RUN_KINDS = ("apply", "reboot", "scan", "auto_off", "agent_update")
SEVERITIES = ("critical", "important", "moderate", "low")
RANK = {"viewer": 0, "operator": 1, "admin": 2}


class ToolError(Exception):
    """A bad tool call or a denied action: reported as an MCP tool error."""


# ─── Tool descriptions (the types an assistant sees) ────────────────────────

TARGET_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "description": "Which hosts: at least one of hosts, groups, tags or all.",
    "properties": {
        "all": {"type": "boolean", "default": False, "description": "Every host"},
        "hosts": {"type": "array", "items": {"type": "string"}, "description": "Host names or ids"},
        "groups": {"type": "array", "items": {"type": "string"}, "description": "Group names or ids"},
        "tags": {"type": "array", "items": {"type": "string"}},
        "exclude_tags": {"type": "array", "items": {"type": "string"}},
    },
}

SELECTION_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "description": "For apply: which pending updates to install (default: all).",
    "properties": {
        "mode": {"type": "string", "enum": ["all", "kinds"], "default": "all"},
        "kinds": {"type": "array", "items": {"type": "string",
                                            "enum": ["security", "kernel", "bugfix", "enhancement"]}},
        "include": {"type": "array", "items": {"type": "string"}, "description": "Package globs to always install"},
        "exclude": {"type": "array", "items": {"type": "string"}, "description": "Package globs to never install"},
        "min_severity": {"type": "string", "enum": SEVERITIES},
    },
}


def _tool(name: str, title: str, description: str, inputs: dict, outputs: dict, *,
          read_only: bool, destructive: bool = False) -> dict:
    return {
        "name": name, "title": title, "description": description,
        "inputSchema": inputs, "outputSchema": outputs,
        "annotations": {"readOnlyHint": read_only, "destructiveHint": destructive,
                        "idempotentHint": True, "openWorldHint": True},
    }


TOOLS = [
    _tool("list_hosts", "List hosts",
          "List hosts with the same filters as `fw hosts list`. Read-only: a viewer token can use it.",
          {"type": "object", "additionalProperties": False, "properties": {
              "status": {"type": "string", "default": "all",
                         "enum": ["all", "updates", "security", "reboot", "unreachable", "never", "auto", "agent_old"]},
              "group": {"type": "string", "description": "Group name or id, or 'none'"},
              "tag": {"type": "string"},
              "os": {"type": "string", "description": "As shown, e.g. 'Ubuntu 24.04.1 LTS'"},
              "mode": {"type": "string", "enum": ["agent", "ssh"]},
              "search": {"type": "string", "description": "Name, address, package or advisory"},
              "limit": {"type": "integer", "minimum": 1, "maximum": 5000,
                        "description": "At most this many hosts (default: all)"}}},
          {"type": "object", "required": ["hosts", "count"], "properties": {
              "hosts": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
              "count": {"type": "integer"}}},
          read_only=True),
    _tool("show_pending_updates", "Show pending updates",
          "The pending packages on one host, as `fw updates list` shows them. Read-only.",
          {"type": "object", "additionalProperties": False, "required": ["host"], "properties": {
              "host": {"type": "string", "description": "Host name or id"},
              "kind": {"type": "string", "default": "all", "enum": ["all", "security", "kernel", "held"]}}},
          {"type": "object", "required": ["updates"], "properties": {
              "updates": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
              "counts": {"type": "object", "additionalProperties": True}}},
          read_only=True),
    _tool("preview_run", "Preview a run",
          "Dry run: what a run would do now, without changing a single host. Returns a short-lived preview_id; "
          "start_run takes that id and sends the same request. Without pick, packages that became pending after "
          "the preview are included too; use pick to pin versions. Viewer tokens can preview.",
          {"type": "object", "additionalProperties": False, "required": ["target"], "properties": {
              "kind": {"type": "string", "default": "apply", "enum": RUN_KINDS},
              "target": TARGET_SCHEMA,
              "selection": SELECTION_SCHEMA,
              "pick": {"type": "array", "items": {"type": "string"},
                       "description": "Apply only: packages pinned to the versions pending now; needs named hosts"},
              "title": {"type": "string"},
              "batch_size": {"type": "integer", "minimum": 0, "description": "Hosts at a time (0: all at once)"},
              "batch_percent": {"type": "integer", "minimum": 0, "maximum": 100},
              "canary": {"type": "boolean", "default": False},
              "max_failures": {"type": "integer", "minimum": 0, "default": 0},
              "reboot": {"type": "string", "default": "never", "enum": ["never", "if_needed", "always"]}}},
          {"type": "object", "required": ["preview_id", "kind", "summary"], "properties": {
              "preview_id": {"type": "string"}, "kind": {"type": "string"},
              "summary": {"type": "object", "additionalProperties": True},
              "target": {"type": "object", "additionalProperties": True},
              "expires_in_seconds": {"type": "integer"}}},
          read_only=True),
    _tool("start_run", "Start a previewed run",
          "Start the exact run returned by preview_run, with an idempotency key. Needs an operator or admin token: "
          "a viewer token is refused before anything is sent to the server. Repeating the same preview id returns "
          "the original run instead of starting another.",
          {"type": "object", "additionalProperties": False, "required": ["preview_id"], "properties": {
              "preview_id": {"type": "string", "description": "From preview_run (valid for 15 minutes)"}}},
          {"type": "object", "required": ["run_id", "status"], "properties": {
              "run_id": {"type": "integer"},
              "status": {"type": "string", "enum": ["started", "already_started"]},
              "preview_id": {"type": "string"}}},
          read_only=False, destructive=True),
    _tool("follow_run", "Follow a run",
          "Read the run's Server-Sent Events until it ends. Read-only, so a viewer token can follow a run. "
          "The number of events is capped; ask again with a later call if it was truncated.",
          {"type": "object", "additionalProperties": False, "required": ["run_id"], "properties": {
              "run_id": {"type": "integer", "minimum": 1},
              "max_events": {"type": "integer", "minimum": 1, "maximum": MAX_EVENTS,
                             "default": DEFAULT_MAX_EVENTS},
              "include_logs": {"type": "boolean", "default": False,
                               "description": "Include full host log events (can be large)"}}},
          {"type": "object", "required": ["run_id", "status", "events", "truncated"], "properties": {
              "run_id": {"type": "integer"}, "status": {"type": "string"},
              "events": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
              "truncated": {"type": "boolean"}}},
          read_only=True),
]

TOOL_NAMES = {t["name"] for t in TOOLS}


# ─── Argument checking (small, explicit: the schemas above are the contract) ─

def _object(value: Any, what: str) -> dict:
    if not isinstance(value, dict):
        raise ToolError(f"'{what}' must be an object")
    return value


def _only(args: dict, allowed: set[str], what: str) -> None:
    extra = sorted(set(args) - allowed)
    if extra:
        raise ToolError(f"Unknown {what} field(s): {', '.join(extra)}")


def _text(args: dict, key: str, *, default: Optional[str] = None, required: bool = False) -> Optional[str]:
    value = args.get(key, default)
    if value is None:
        if required:
            raise ToolError(f"'{key}' is required")
        return None
    if not isinstance(value, str):
        raise ToolError(f"'{key}' must be a string")
    return value


def _integer(args: dict, key: str, *, default: Optional[int] = None, minimum: Optional[int] = None,
             maximum: Optional[int] = None) -> int:
    value = args.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolError(f"'{key}' must be an integer")
    if minimum is not None and value < minimum or maximum is not None and value > maximum:
        raise ToolError(f"'{key}' must be between {minimum} and {maximum}")
    return value


def _flag(args: dict, key: str, default: bool = False) -> bool:
    value = args.get(key, default)
    if not isinstance(value, bool):
        raise ToolError(f"'{key}' must be true or false")
    return value


def _strings(args: dict, key: str) -> list[str]:
    value = args.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ToolError(f"'{key}' must be a list of strings")
    return value


def _enum(value: str, key: str, choices: tuple[str, ...]) -> str:
    if value not in choices:
        raise ToolError(f"'{key}' must be one of: {', '.join(choices)}")
    return value


def _target(api: Client, value: Any) -> dict:
    args = _object(value, "target")
    _only(args, {"all", "hosts", "groups", "tags", "exclude_tags"}, "target")
    rs = Resolver(api)
    target = {
        "all": _flag(args, "all"),
        "hosts": rs.hosts(_strings(args, "hosts")),
        "groups": [g for g in rs.groups(_strings(args, "groups")) if g is not None],
        "tags": _strings(args, "tags"),
        "exclude_tags": _strings(args, "exclude_tags"),
    }
    if not any(target.values()):
        raise ToolError("Say which hosts: hosts, groups, tags or all.")
    return target


def _selection(value: Any) -> dict:
    args = _object(value, "selection")
    _only(args, {"mode", "kinds", "include", "exclude", "min_severity"}, "selection")
    kinds = [_enum(k, "selection.kinds", ("security", "kernel", "bugfix", "enhancement"))
             for k in _strings(args, "kinds")]
    include, exclude = _strings(args, "include"), _strings(args, "exclude")
    severity = _text(args, "min_severity")
    mode = _enum(_text(args, "mode", default="all") or "all", "selection.mode", ("all", "kinds"))
    if mode == "kinds" or kinds or include or severity:
        sel: dict[str, Any] = {"mode": "kinds", "kinds": kinds, "include": include}
        if severity:
            sel["min_severity"] = _enum(severity, "selection.min_severity", SEVERITIES)
    else:
        sel = {"mode": "all"}
    sel["exclude"] = exclude
    return sel


def _run_body(api: Client, args: dict) -> tuple[dict, list[str]]:
    """The same body `fw run …` sends, built from typed MCP arguments."""
    _only(args, {"kind", "target", "selection", "pick", "title", "batch_size", "batch_percent",
                 "canary", "max_failures", "reboot"}, "preview_run arguments")
    kind = _enum(_text(args, "kind", default="apply") or "apply", "kind", RUN_KINDS)
    target = _target(api, args.get("target"))
    picked = _strings(args, "pick")
    if picked and kind != "apply":
        raise ToolError("'pick' is only for apply runs.")
    size = _integer(args, "batch_size", default=0, minimum=0)
    percent = _integer(args, "batch_percent", default=0, minimum=0, maximum=100)
    if size and percent:
        raise ToolError("Use batch_size or batch_percent, not both.")
    body = {
        "kind": kind, "target": target, "title": _text(args, "title", default="") or "",
        "batch_size": size, "batch_percent": percent,
        "canary": _flag(args, "canary"),
        "max_failures": _integer(args, "max_failures", default=0, minimum=0),
        "reboot": _enum(_text(args, "reboot", default="never") or "never", "reboot",
                        ("never", "if_needed", "always")),
    }
    if kind == "apply":
        if picked:
            if not target["hosts"] or target["all"] or target["groups"] or target["tags"]:
                raise ToolError("'pick' needs hosts named in target, not groups, tags or all.")
            body["picked"] = {str(h): [{"name": p} for p in picked] for h in target["hosts"]}
        else:
            body["selection"] = _selection(args.get("selection", {}))
    return body, picked


# ─── The server ─────────────────────────────────────────────────────────────

@dataclass
class _Preview:
    body: dict
    summary: dict
    token_id: Any
    created: float
    run_id: Optional[int] = None


class MCPServer:
    def __init__(self, api: Client, *, previews: Optional[dict[str, _Preview]] = None,
                 clock=time.monotonic) -> None:
        self.api = api
        self.previews = previews if previews is not None else {}
        self.clock = clock

    # Public, also handy for tests and embedding.

    def call_tool(self, name: Any, arguments: Any = None) -> dict:
        if not isinstance(name, str) or name not in TOOL_NAMES:
            raise ToolError(f"Unknown tool: {name}")
        args = _object(arguments if arguments is not None else {}, "arguments")
        me = _object(self.api.get("/me"), "the /me answer")
        if name == "list_hosts":
            return self._list_hosts(args)
        if name == "show_pending_updates":
            return self._pending_updates(args)
        if name == "preview_run":
            return self._preview(args, me)
        if name == "start_run":
            return self._start(args, me)
        return self._follow(args)

    def handle(self, message: Any) -> Optional[dict]:
        """One JSON-RPC message in, one reply out (None for notifications)."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, -32600, "Invalid Request")
        method, mid, params = message.get("method"), message.get("id"), message.get("params", {})
        if mid is None:
            return None
        try:
            if method == "initialize":
                requested = _object(params, "initialize params").get("protocolVersion")
                version = requested if requested in SUPPORTED_VERSIONS else PROTOCOL_VERSION
                result = {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "fleetwright", "version": __version__},
                    "instructions": "Call preview_run before start_run; start_run needs an operator token.",
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                call = _object(params, "tools/call params")
                try:
                    result = _tool_ok(self.call_tool(call.get("name"), call.get("arguments", {})))
                except (ToolError, CLIError) as e:
                    result = _tool_error(str(e))
            else:
                return _error(mid, -32601, f"Method not found: {method}")
            return {"jsonrpc": "2.0", "id": mid, "result": result}
        except (ToolError, CLIError) as e:
            return _error(mid, -32000, str(e))
        except Exception as e:  # noqa: BLE001 - one bad call must not kill the stdio server
            print(f"fw mcp: {type(e).__name__}: {e}", file=sys.stderr)
            return _error(mid, -32603, "Internal error")

    def serve(self, stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> int:
        stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                reply = self.handle(json.loads(line))
            except ValueError:
                reply = _error(None, -32700, "Parse error")
            if reply is not None:
                stdout.write(json.dumps(reply, separators=(",", ":"), default=str) + "\n")
                stdout.flush()
        return 0

    # The five tools.

    def _list_hosts(self, args: dict) -> dict:
        _only(args, {"status", "group", "tag", "os", "mode", "search", "limit"}, "list_hosts arguments")
        status = _enum(_text(args, "status", default="all") or "all", "status",
                       ("all", "updates", "security", "reboot", "unreachable", "never", "auto", "agent_old"))
        rs = Resolver(self.api)
        params = {
            "status": status,
            "group": "none" if _text(args, "group") == "none" else (rs.group(_text(args, "group")) or ""),
            "tag": _text(args, "tag") or "", "os": _text(args, "os") or "",
            "mode": _enum(_text(args, "mode") or "agent", "mode", ("agent", "ssh"))
            if _text(args, "mode") else "",
            "q": _text(args, "search") or "",
        }
        limit = args.get("limit")
        if limit is not None:
            rows = self.api.get("/hosts", limit=_integer(args, "limit", minimum=1, maximum=5000), **params)["hosts"]
        else:
            rows = list(self.api.pages("/hosts", "hosts", limit=1000, **params))
        return {"hosts": rows, "count": len(rows)}

    def _pending_updates(self, args: dict) -> dict:
        _only(args, {"host", "kind"}, "show_pending_updates arguments")
        host = _text(args, "host", required=True)
        kind = _enum(_text(args, "kind", default="all") or "all", "kind", ("all", "security", "kernel", "held"))
        hid = Resolver(self.api).host(host)
        return _object(self.api.get(f"/hosts/{hid}/updates", kind=kind), "the updates answer")

    def _preview(self, args: dict, me: dict) -> dict:
        body, picked = _run_body(self.api, args)
        self._prune()
        result = preview_run(self.api, body["kind"], body, picked)
        if result.get("not_pending"):
            raise ToolError("Not pending, so a run would refuse: " + ", ".join(
                f"{m['package']} on host {m['host']}" for m in result["not_pending"]))
        pid = secrets.token_urlsafe(18)
        self.previews[pid] = _Preview(body=body, summary=result, token_id=me.get("token_id"), created=self.clock())
        return {"preview_id": pid, "kind": body["kind"], "summary": result, "target": body["target"],
                "expires_in_seconds": PREVIEW_TTL}

    def _start(self, args: dict, me: dict) -> dict:
        _only(args, {"preview_id"}, "start_run arguments")
        role = me.get("role")
        if RANK.get(role, -1) < RANK["operator"]:
            raise ToolError(f"This needs an operator or admin token; yours is {role}. Nothing was started.")
        pid = _text(args, "preview_id", required=True)
        self._prune()
        preview = self.previews.get(pid)
        if preview is None:
            raise ToolError("Unknown or expired preview. Call preview_run again before starting a run.")
        if preview.token_id != me.get("token_id"):
            raise ToolError("That preview belongs to a different token. Call preview_run with this token.")
        if preview.run_id is not None:
            return {"run_id": preview.run_id, "status": "already_started", "preview_id": pid}
        r = self.api.post("/runs", preview.body, headers={"Idempotency-Key": f"fw-mcp-{pid}"})
        preview.run_id = r["run_id"]
        return {"run_id": r["run_id"], "status": "started", "preview_id": pid}

    def _follow(self, args: dict) -> dict:
        _only(args, {"run_id", "max_events", "include_logs"}, "follow_run arguments")
        run_id = _integer(args, "run_id", minimum=1)
        limit = _integer(args, "max_events", default=DEFAULT_MAX_EVENTS, minimum=1, maximum=MAX_EVENTS)
        logs = _flag(args, "include_logs")
        events: list[dict] = []
        status = None
        truncated = False
        for event, data in self.api.events(f"/runs/{run_id}/events"):
            if event == "end":
                status = (data or {}).get("status", status)
                break
            if event == "run" and isinstance(data, dict) and data.get("status"):
                status = data["status"]
            if event == "log" and not logs:
                continue
            events.append({"event": event, "data": data})
            if len(events) >= limit:
                truncated = True
                break
        if truncated or status is None:
            run = _object(self.api.get(f"/runs/{run_id}"), "the run answer")
            status = run.get("status", status)
        return {"run_id": run_id, "status": status, "events": events, "truncated": truncated}

    def _prune(self) -> None:
        cutoff = self.clock() - PREVIEW_TTL
        for pid, preview in list(self.previews.items()):
            if preview.created < cutoff:
                del self.previews[pid]
        while len(self.previews) > MAX_PREVIEWS:
            del self.previews[next(iter(self.previews))]


def _error(mid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _tool_ok(result: dict) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(result, indent=2, default=str)}],
            "structuredContent": result}


def _tool_error(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}
