"""Test-only server for the notifications browser tests.

Runs the real FleetWright pages and actions, with the database replaced by an
in-memory store holding sample data (no Postgres, no real mail or webhook).
It also adds `/__test/` routes that sign in as a sample admin and reset the data.
Not used in production: nothing imports this module except the browser tests.

    python3 tests/browser/notifications_server.py 8765
"""

import sys
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from fastapi import Request  # noqa: E402
from starlette.responses import RedirectResponse  # noqa: E402

from fleetwright import db, notify, security, web  # noqa: E402

EVENT = next(iter(notify.EVENTS))
ADMIN = {"id": 1, "email": "admin@example.net", "name": "Ada Example", "role": "admin", "session_version": 0}


def sample_channels():
    return [
        {"id": 1, "name": "Ops email", "kind": "email", "enabled": True, "events": [EVENT],
         "config": {"host": "smtp.example.net", "port": "587", "security": "starttls", "username": "alerts",
                    "from": "fleetwright@example.net", "to": "ops@example.net"},
         "secret_enc": "enc-sample", "last_error": None, "last_sent_at": None},
        {"id": 2, "name": "Chat webhook", "kind": "webhook", "enabled": True, "events": [EVENT],
         "config": {"url": "https://hooks.example.net/fleetwright"},
         "secret_enc": None, "last_error": None, "last_sent_at": None},
    ]


def sample_groups():
    return [{"id": 1, "name": "web-tier", "description": "Public web servers", "hosts": 12, "health_url": "",
             "health_service": "", "health_timeout": 30, "health_retries": 3, "health_stop": True,
             "last_run": None}]


STORE = {"channels": sample_channels(), "groups": sample_groups()}


def reset():
    STORE["channels"] = sample_channels()
    STORE["groups"] = sample_groups()
    STORE.pop("enroll_tokens", None)
    STORE.pop("notify_reboot_days", None)


def ago(days):
    return datetime.now(timezone.utc) - timedelta(days=days)


def compliance_hosts():
    def host(i, name, group, held=(), scanned=0.1, patched=7):
        return {"id": i, "name": name, "group_name": group, "held": list(held), "os_holds": [],
                "last_scan_at": None if scanned is None else ago(scanned), "last_patched_at": ago(patched)}

    return [host(3, "app-01", "apps"), host(2, "db-02", "data", held=["postgresql*"], patched=56),
            host(4, "new-worker-with-a-rather-long-name-01", None, scanned=None),
            host(1, "web-07", "web-tier", patched=14)]


async def fetchval(sql, *args):
    if "key = 'notify_reboot_days'" in sql:
        return STORE.get("notify_reboot_days")
    if "EXISTS (SELECT 1 FROM users)" in sql or "SELECT COUNT(*) FROM users" in sql:
        return True
    if "INSERT INTO enroll_tokens" in sql:
        STORE.setdefault("enroll_tokens", []).append(args)
        return len(STORE["enroll_tokens"])
    return None  # e.g. the unreachable-wait setting: use the default


async def fetchone(sql, *args):
    if "FROM hosts h WHERE" in sql and "COUNT(*) FILTER" in sql:  # hosts page counts: no hosts here
        return defaultdict(int)
    if "FROM groups WHERE id" in sql:
        return next((dict(g) for g in STORE["groups"] if g["id"] == args[0]), None)
    if "FROM runs r JOIN tasks t" in sql:
        return next((g["last_run"] for g in STORE["groups"] if str(g["id"]) == args[0]), None)
    if "FROM users WHERE id" in sql:
        return dict(ADMIN)
    if "COUNT(*) AS enrolled" in sql:
        return {"enrolled": 0, "connected": 0, "updatable": 0, "too_old": 0}
    if "FROM notify_channels WHERE id" in sql:
        return next((dict(c) for c in STORE["channels"] if c["id"] == args[0]), None)
    return None


async def fetch(sql, *args):
    if "FROM groups g ORDER BY name" in sql:
        return [dict(g) for g in STORE["groups"]]
    if "AS last_patched_at" in sql:  # the compliance report
        return compliance_hosts()
    if "p.security_since" in sql:
        return [{"host_id": 1, "name": "openssl", "is_security": True, "security_since": ago(38.5),
                 "first_seen_at": ago(38.5)},
                {"host_id": 2, "name": "postgresql-16", "is_security": True, "security_since": ago(60),
                 "first_seen_at": ago(60)}]
    if "FROM notify_channels c" in sql:
        return [{**c, "has_secret": c["secret_enc"] is not None, "queued": 0} for c in STORE["channels"]]
    return []


async def execute(sql, *args):
    if "INSERT INTO settings" in sql:
        STORE[args[0]] = args[1]
        return 1
    if sql.lstrip().startswith("UPDATE groups SET health_url"):
        for g in STORE["groups"]:
            if g["id"] == args[5]:
                g.update(health_url=args[0], health_timeout=args[1], health_retries=args[2], health_stop=args[3],
                         health_service=args[4])
                g["last_run"] = {"id": 41, "title": "Weekly security patches for the web tier", "checked": 12,
                                 "passed": 12, "batches_held": 0}
                return 1
    if sql.lstrip().startswith("UPDATE notify_channels"):
        name, cfg, secret_enc, events, channel_id = args
        for c in STORE["channels"]:
            if c["id"] == channel_id:
                c.update(name=name, config=cfg.obj, secret_enc=secret_enc, events=events)
                return 1
    return 0


async def audit(*args, **kwargs):
    return None


@asynccontextmanager
async def _no_lifespan(_app):
    yield


def install():
    web.app.router.lifespan_context = _no_lifespan
    db.fetchval, db.fetchone, db.fetch, db.execute, db.audit = fetchval, fetchone, fetch, execute, audit
    security.encrypt = lambda value: f"enc-{value}"
    web.OPEN_PATHS = tuple(web.OPEN_PATHS) + ("/__test/",)

    @web.app.get("/__test/sign-in")
    async def sign_in(request: Request):
        request.session["uid"] = ADMIN["id"]
        request.session["sv"] = ADMIN["session_version"]
        return RedirectResponse("/settings/notifications", status_code=303)

    @web.app.get("/__test/sign-in-agents")
    async def sign_in_agents(request: Request):
        request.session["uid"] = ADMIN["id"]
        request.session["sv"] = ADMIN["session_version"]
        return RedirectResponse("/settings/agents", status_code=303)

    @web.app.get("/__test/enroll-tokens")
    async def enroll_tokens_route():
        return {"count": len(STORE.get("enroll_tokens", []))}

    # The overview page with made-up status numbers (its real queries need the database).
    @web.app.get("/overview-sample")
    async def overview_sample(request: Request):
        return web.render(
            request, "overview.html",
            t={"hosts": 12, "agents": 8, "ssh": 4, "with_updates": 3, "with_security": 1, "reboot": 2,
               "unreachable": 1, "unreachable_agent": 1, "last_scan": None},
            pkgs={"pending": 40, "advisories": 5, "critical_hosts": 1},
            runs24={"active": 0, "failed": 0, "runs": 0}, groups=[], runs=[],
            days=[{"day": datetime(2026, 12, 16 + i).date(), "hosts": i % 3, "failed": 0} for i in range(14)], peak=2,
            oses=[], top_os=1, attention=[])

    @web.app.get("/__test/reset")
    async def reset_route():
        reset()
        return RedirectResponse("/login", status_code=303)


if __name__ == "__main__":
    import uvicorn

    install()
    uvicorn.run(web.app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8765)
