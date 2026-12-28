"""Test-only server for the pre-flight browser tests (#93).

The real page, form handling and state rules, with the hosts' answers kept in
memory and starting a run only recorded. Not used in production.

    python3 tests/browser/preflight_server.py 8765
"""

import sys
from datetime import datetime, timedelta, timezone

import notifications_server as base  # same folder; also puts the repo root on the path

from fleetwright import preflight, web  # noqa: E402
from fleetwright.views import hosts as view  # noqa: E402

CHECKS: dict = {}
STARTED: list = []
LIMITS = {"/": 2048, "/var": 2048, "/boot": 200}


def task(i, status="done", result=None, name=None):
    return {"host_id": i, "name": name or f"web-{i:02}", "group_name": "web-tier", "status": status,
            "detail": None, "created_at": datetime.now(timezone.utc) - timedelta(minutes=2),
            "args": {"check": "sample", "kind": "security", "min_free_mb": LIMITS, "back": "/hosts"},
            "result": result}


def passed(lock=None, low=()):
    return {"ok": True, "low": list(low), "lock": lock}


def samples():
    held = {"by": "unattended-upgr", "pid": 2214}
    low = ["/var has 812 MB free, needs 2048 MB"]
    lines = [task(i, result=passed(held if i == 3 else None, low if i == 7 else ())) for i in range(1, 13)]
    return {
        "answered": lines,
        "checking": [task(i, result=passed()) if i <= 7 else task(i, "queued") for i in range(1, 13)],
        "unchecked": lines[:11] + [task(12, result={
            "not_checked": "agent 0.2.4 is older than 0.3.0: run the install command on it once"},
            name="web-12-with-a-rather-long-host-name.internal")],
    }


async def load(token):
    tasks = CHECKS.get(token)
    return preflight.summarize(token, tasks) if tasks else None


async def discard(token):
    return len(CHECKS.pop(token, []))


async def create(kind, host_ids, *, batch_size=0, back="/hosts"):
    CHECKS["again"] = samples()["answered"]
    return "again"


async def start(who, **kwargs):
    STARTED.append(kwargs)
    return {"run_id": 1}


def install():
    base.install()
    preflight.load, preflight.discard, preflight.create = load, discard, create
    view.run_actions.start = start

    @web.app.get("/__test/preflight/{sample}")
    async def open_sample(sample: str):
        CHECKS[sample] = samples()[sample]
        STARTED.clear()
        return {"token": sample}

    @web.app.get("/__test/started")
    async def started():
        return STARTED


if __name__ == "__main__":
    import uvicorn

    install()
    uvicorn.run(web.app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8765)
