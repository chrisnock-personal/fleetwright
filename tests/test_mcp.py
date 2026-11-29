"""fw's MCP server: protocol, typed tools, role boundary and preview-before-start."""

import io
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cli"))
import fleetwright_cli.client as cli_client  # noqa: E402
from fleetwright_cli import main as fw  # noqa: E402
from fleetwright_cli.client import Client  # noqa: E402
from fleetwright_cli.mcp import MCPServer, PREVIEW_TTL, TOOLS  # noqa: E402

HOSTS = [{"id": 1, "name": "web-01", "group_name": "web", "pending_count": 3, "security_count": 1},
         {"id": 2, "name": "web-02", "group_name": "web", "pending_count": 0, "security_count": 0}]
ROLE = {"role": "viewer", "token_id": 7}
SEEN = []
RUN_ID = 42


class FakeAPI(BaseHTTPRequestHandler):
    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self):
        return self.headers.get("Authorization") == "Bearer fwt_good"

    def do_GET(self):
        SEEN.append(("GET", self.path, self.headers.get("Authorization")))
        if not self._authorized():
            return self._send(401, {"error": {"code": "unauthorized", "message": "Send a valid API token"}})
        path = self.path.split("?", 1)[0]
        if path == "/api/v1/me":
            return self._send(200, {"user_id": 1, "name": "Sam", "role": ROLE["role"],
                                    "token_id": ROLE["token_id"], "token_name": "ci"})
        if path == "/api/v1/hosts":
            return self._send(200, {"hosts": HOSTS, "counts": {}, "total": len(HOSTS), "next_cursor": None})
        if path == "/api/v1/groups":
            return self._send(200, {"groups": [{"id": 3, "name": "web", "hosts": 2}]})
        if path.startswith("/api/v1/hosts/") and path.endswith("/updates"):
            return self._send(200, {"updates": [{"name": "openssl", "current": "3.0.1", "available": "3.0.2",
                                                 "kind": "security", "severity": "important", "is_kernel": False,
                                                 "held": False, "advisory": None}], "counts": {}})
        if path == f"/api/v1/runs/{RUN_ID}/events":
            payload = (b'event: run\ndata: {"id": 42, "status": "running"}\n\n'
                       b'event: task\ndata: {"id": 1, "host": "web-01", "status": "done"}\n\n'
                       b'event: log\ndata: {"host": "web-01", "text": "ok\\n"}\n\n'
                       b'event: end\ndata: {"status": "done"}\n\n')
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if path == f"/api/v1/runs/{RUN_ID}":
            return self._send(200, {"id": RUN_ID, "status": "done", "tasks": []})
        return self._send(404, {"error": {"code": "not_found", "message": "No such thing"}})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
        SEEN.append(("POST", self.path, body, self.headers.get("Idempotency-Key")))
        if not self._authorized():
            return self._send(401, {"error": {"code": "unauthorized", "message": "Send a valid API token"}})
        if self.path == "/api/v1/policies/preview":
            return self._send(200, {"hosts": 2, "updates": 5, "affected": 1, "reboot_hosts": 0})
        if self.path == "/api/v1/runs":
            if ROLE["role"] == "viewer":
                return self._send(403, {"error": {"code": "forbidden", "message": "This needs the Operator role."}})
            return self._send(201, {"run_id": RUN_ID})
        return self._send(404, {"error": {"code": "not_found", "message": "No such thing"}})

    def log_message(self, *args):
        pass


@pytest.fixture
def api():
    srv = HTTPServer(("127.0.0.1", 0), FakeAPI)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ROLE.update(role="viewer", token_id=7)
    SEEN.clear()
    yield Client(f"http://127.0.0.1:{srv.server_port}", "fwt_good")
    srv.shutdown()
    srv.server_close()


def request(method, params=None, mid=1):
    return {"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}


def tool(server, name, arguments=None, role="viewer", token_id=7):
    ROLE.update(role=role, token_id=token_id)
    return server.handle(request("tools/call", {"name": name, "arguments": arguments or {}}))


def structured(reply):
    assert "result" in reply, reply
    return reply["result"]["structuredContent"]


def error_text(reply):
    assert reply["result"]["isError"] is True, reply
    return reply["result"]["content"][0]["text"]


def posts(path):
    return [call for call in SEEN if call[0] == "POST" and call[1] == path]


def test_protocol_handshake_and_tool_schemas(api):
    server = MCPServer(api)
    hello = server.handle(request("initialize", {"protocolVersion": "2024-11-05"}))
    assert hello["result"]["protocolVersion"] == "2024-11-05"
    assert hello["result"]["capabilities"]["tools"] == {"listChanged": False}
    assert "preview_run before start_run" in hello["result"]["instructions"]
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.handle(request("ping"))["result"] == {}
    assert server.handle({"jsonrpc": "2.0", "id": 1, "method": "nope"})["error"]["code"] == -32601

    tools = server.handle(request("tools/list"))["result"]["tools"]
    assert [t["name"] for t in tools] == ["list_hosts", "show_pending_updates", "preview_run", "start_run",
                                          "follow_run"]
    assert all(t["inputSchema"]["type"] == "object" and "outputSchema" in t for t in tools)
    assert next(t for t in tools if t["name"] == "start_run")["annotations"]["destructiveHint"] is True
    assert next(t for t in tools if t["name"] == "list_hosts")["annotations"]["readOnlyHint"] is True
    assert TOOLS[2]["inputSchema"]["properties"]["target"] is not None


def test_viewer_can_list_hosts_and_pending_updates(api):
    server = MCPServer(api)
    hosts = structured(tool(server, "list_hosts", {"status": "security", "group": "web", "limit": 1}))
    assert [h["name"] for h in hosts["hosts"]] == ["web-01", "web-02"] and hosts["count"] == 2
    assert any("group=3" in call[1] for call in SEEN)
    pending = structured(tool(server, "show_pending_updates", {"host": "web-02", "kind": "security"}))
    assert pending["updates"][0]["name"] == "openssl"
    assert not posts("/api/v1/runs")


def test_preview_is_dry_run_and_only_operator_can_start(api):
    server = MCPServer(api)
    args = {"kind": "apply", "target": {"hosts": ["web-02"]},
            "selection": {"mode": "kinds", "kinds": ["security"]}, "reboot": "if_needed"}
    preview = structured(tool(server, "preview_run", args))
    pid = preview["preview_id"]
    assert preview["summary"]["updates"] == 5 and preview["target"]["hosts"] == [2]
    assert preview["expires_in_seconds"] == PREVIEW_TTL and not posts("/api/v1/runs")

    denied = tool(server, "start_run", {"preview_id": pid})
    assert "operator or admin token" in error_text(denied) and "Nothing was started" in error_text(denied)
    assert not posts("/api/v1/runs")

    started = structured(tool(server, "start_run", {"preview_id": pid}, role="operator"))
    assert started == {"run_id": RUN_ID, "status": "started", "preview_id": pid}
    runs = posts("/api/v1/runs")
    assert len(runs) == 1 and runs[0][3] == f"fw-mcp-{pid}"
    assert runs[0][2]["selection"]["kinds"] == ["security"] and runs[0][2]["reboot"] == "if_needed"
    assert runs[0][2]["target"]["hosts"] == [2]

    again = structured(tool(server, "start_run", {"preview_id": pid}, role="operator"))
    assert again["status"] == "already_started" and len(posts("/api/v1/runs")) == 1

    other = tool(server, "start_run", {"preview_id": pid}, role="operator", token_id=8)
    assert "different token" in error_text(other) and len(posts("/api/v1/runs")) == 1


def test_preview_ids_are_checked_and_expire(api):
    clock = {"now": 1000.0}
    server = MCPServer(api, clock=lambda: clock["now"])
    assert "Unknown or expired preview" in error_text(tool(server, "start_run", {"preview_id": "nope"},
                                                           role="operator"))
    pid = structured(tool(server, "preview_run", {"target": {"tags": ["web"]}}))["preview_id"]
    clock["now"] += PREVIEW_TTL + 1
    assert "expired preview" in error_text(tool(server, "start_run", {"preview_id": pid}, role="operator"))
    assert not posts("/api/v1/runs")


def test_bad_arguments_and_unavailable_packages_are_tool_errors(api):
    server = MCPServer(api)
    assert "Say which hosts" in error_text(tool(server, "preview_run", {"target": {}}))
    assert "Unknown list_hosts arguments field" in error_text(tool(server, "list_hosts", {"bogus": 1}))
    assert "needs hosts named" in error_text(tool(server, "preview_run",
                                                   {"target": {"groups": ["web"]}, "pick": ["openssl"]}))
    assert "Not pending" in error_text(tool(server, "preview_run",
                                            {"target": {"hosts": ["web-01"]}, "pick": ["curl"]}))
    assert not posts("/api/v1/runs")


def test_follow_run_streams_until_the_end(api):
    result = structured(tool(MCPServer(api), "follow_run", {"run_id": RUN_ID}))
    assert result["status"] == "done" and result["truncated"] is False
    assert [e["event"] for e in result["events"]] == ["run", "task"]  # logs omitted by default
    with_logs = structured(tool(MCPServer(api), "follow_run", {"run_id": RUN_ID, "include_logs": True}))
    assert [e["event"] for e in with_logs["events"]] == ["run", "task", "log"]


def test_stdio_transport_handles_lines_and_bad_json(api):
    source = io.StringIO('not json\n'
                         + json.dumps(request("ping")) + '\n'
                         + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + '\n')
    out = io.StringIO()
    assert MCPServer(api).serve(source, out) == 0
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert lines[0]["error"]["code"] == -32700 and lines[0]["id"] is None
    assert lines[1]["result"] == {} and len(lines) == 2


def test_fw_mcp_subcommand_speaks_stdio(api, monkeypatch, capsys):
    monkeypatch.setenv("FW_URL", f"http://127.0.0.1:{api.port}")
    monkeypatch.setenv("FW_TOKEN", "fwt_good")
    monkeypatch.setattr(cli_client, "load_config", lambda: {"default": None, "profiles": {}})
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(request("ping")) + "\n"))
    assert fw.main(["mcp"]) == 0
    assert json.loads(capsys.readouterr().out)["result"] == {}
