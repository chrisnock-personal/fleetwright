"""The check before installing updates (#93): every host is asked about free disk
space and its package manager lock, and the run starts from those answers.

A check is a set of tasks with op 'preflight' and no run, sharing a token in their
args. A host that can't answer is "not checked", never "ready"."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Optional

from . import config, db, fleet

FIRST_AGENT = (0, 4, 5)      # the first agent that knows the preflight operation
ANSWER_WITHIN = 90           # seconds
STALE_AFTER = 30 * 60        # seconds: older answers are checked again, not acted on

KINDS = {
    "security": ({"mode": "kinds", "kinds": ["security"]}, "Security updates", "Security updates (not all)"),
    "all": ({"mode": "all"}, "All updates", "All updates"),
}


def _version(text: Optional[str]) -> tuple:
    try:
        return tuple(int(p) for p in (text or "").split("."))
    except ValueError:
        return ()


def cannot_check(host: dict) -> Optional[str]:
    """Why this host can't be asked at all, or None."""
    if host["mode"] == "ssh":
        return None if host.get("credential_id") else "no SSH key is set"
    version = host.get("agent_version")
    if version and not host.get("agent_bundle"):
        return f"agent {version} is older than 0.3.0: run the install command on it once"
    if not host.get("agent_connected"):
        return "the agent is not connected"
    if _version(version) < FIRST_AGENT:
        return f"agent {version or '?'} can't run this check: update the agent"
    return None


async def create(kind: str, host_ids: list[int], *, batch_size: int = 0, back: str = "/hosts") -> Optional[str]:
    """Ask every host. Returns the check's token, or None when no host exists."""
    hosts = await db.fetch("""SELECT id, mode, credential_id, agent_version, agent_bundle, agent_connected
                                FROM hosts WHERE id = ANY(%s) ORDER BY name""", [int(h) for h in host_ids])
    if not hosts:
        return None
    token = secrets.token_urlsafe(9)
    args = db.J({"check": token, "kind": kind, "batch_size": max(0, batch_size), "back": back,
                 "min_free_mb": config.MIN_FREE_MB})
    for h in hosts:
        why = cannot_check(h)
        if why:
            await db.execute("""INSERT INTO tasks (host_id, op, args, status, result, finished_at)
                                VALUES (%s, 'preflight', %s, 'done', %s, NOW())""",
                             h["id"], args, db.J({"not_checked": why}))
        else:
            await db.execute("INSERT INTO tasks (host_id, op, args, status) VALUES (%s, 'preflight', %s, 'queued')",
                             h["id"], args)
    await db.notify(fleet.TASK_CHANNEL, "preflight")
    return token


def host_state(task: dict) -> dict:
    """One host's answer: state is checking, ready, skipped or not_checked."""
    result = task.get("result") or {}
    out = {"id": task["host_id"], "name": task["name"], "state": "not_checked", "why": "", "low": [], "lock": None}
    if task["status"] in ("queued", "running"):
        out["state"] = "checking"
    elif result.get("not_checked"):
        out["why"] = result["not_checked"]
    elif task["status"] == "done" and result.get("ok") and isinstance(result.get("low"), list):
        out["low"], out["lock"] = result["low"], result.get("lock")
        out["state"] = "skipped" if out["low"] else "ready"
    else:
        error = str(result.get("error") or task.get("detail") or "the check failed")
        if "unknown operation" in error:
            error = "its FleetWright script is too old: rerun the agentless install command from Settings"
        out["why"] = error
    return out


def _rule(minimums: dict) -> str:
    def size(mb: int) -> str:
        return f"{mb / 1024:g} GB" if mb >= 1024 else f"{mb} MB"

    by_size: dict[int, list[str]] = {}
    for path, mb in minimums.items():
        if mb > 0:
            by_size.setdefault(mb, []).append(path)
    return ", ".join(f"at least {size(mb)} on {' and '.join(paths)}" for mb, paths in by_size.items()) or "off"


async def load(token: str) -> Optional[dict]:
    """The check as the page shows it, or None once it was started, cancelled or swept."""
    # A host that hasn't answered in time is given up on, so the answers stop moving.
    await db.execute("""UPDATE tasks SET status = 'failed', finished_at = NOW(),
                               detail = 'no answer in time: it may be busy with another task'
                         WHERE op = 'preflight' AND args->>'check' = %s AND status IN ('queued', 'running')
                           AND created_at < NOW() - make_interval(secs => %s)""", token, ANSWER_WITHIN)
    tasks = await db.fetch("""SELECT t.host_id, t.status, t.detail, t.args, t.result, t.created_at, h.name,
                                     g.name AS group_name
                                FROM tasks t JOIN hosts h ON h.id = t.host_id
                                LEFT JOIN groups g ON g.id = h.group_id
                               WHERE t.op = 'preflight' AND t.args->>'check' = %s ORDER BY h.name""", token)
    return summarize(token, tasks) if tasks else None


def summarize(token: str, tasks: list[dict]) -> dict:
    args = tasks[0]["args"]
    selection, title, updates = KINDS[args["kind"]]
    hosts = [host_state(t) for t in tasks]
    by = {s: [h for h in hosts if h["state"] == s] for s in ("checking", "ready", "skipped", "not_checked")}
    age = max(0, int((datetime.now(timezone.utc) - min(t["created_at"] for t in tasks)).total_seconds()))
    groups = {t["group_name"] for t in tasks}
    count = f"{len(hosts)} host{'s' if len(hosts) != 1 else ''}"
    if len(hosts) == 1:
        name = hosts[0]["name"]
    elif len(groups) == 1 and None not in groups:
        name = f"{next(iter(groups))}, {count}"
    else:
        name = count
    return {"token": token, "kind": args["kind"], "selection": selection, "title": title, "updates": updates,
            "batch_size": args.get("batch_size") or 0, "back": args.get("back") or "/hosts", "name": name,
            "hosts": hosts, **by, "locked": [h for h in hosts if h["lock"]],
            "answered": len(hosts) - len(by["checking"]), "rule": _rule(args.get("min_free_mb") or {}),
            "age": age, "stale": age > STALE_AFTER}


def to_start(check: dict, shown_ready: list, include: list) -> list[int]:
    """The hosts Start runs: those the page showed as ready that still are, and the
    unchecked ones ticked by hand. A host short of disk space is never among them."""
    ready = {str(h["id"]) for h in check["ready"]} & set(shown_ready)
    unchecked = {str(h["id"]) for h in check["not_checked"]} & set(include)
    return [h["id"] for h in check["hosts"] if str(h["id"]) in ready | unchecked]


async def discard(token: str) -> int:
    return await db.execute("DELETE FROM tasks WHERE op = 'preflight' AND args->>'check' = %s", token)
