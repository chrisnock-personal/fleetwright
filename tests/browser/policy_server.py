"""Test-only server for the policy editor browser test (#100).

The real editor page and form handling, with one sample policy kept in memory.
The role checks and saving in actions/schedules.py are replaced, so no database
is used. Not used in production.

    python3 tests/browser/policy_server.py 8765
"""

import sys
from datetime import time

import notifications_server as base  # same folder; also puts the repo root on the path

from fleetwright import db, web  # noqa: E402
from fleetwright.views import schedules as view  # noqa: E402

STORE: dict = {}

_fetchone = base.fetchone


async def fetchone(sql, *args):
    if sql.startswith("SELECT * FROM policies WHERE id"):
        return dict(STORE["policy"])
    return await _fetchone(sql, *args)


async def get_policy(who, pid):
    return {"policy_id": pid}


async def preview(who, target, selection):
    return {"hosts": 0, "updates": 0, "affected": 0, "reboot_hosts": 0}


async def save_policy(who, p, pid=None):
    hh, mm = p["at_time"].split(":")[:2]
    STORE["policy"] = dict(p, id=pid, at_time=time(int(hh), int(mm)))
    STORE["saves"] += 1
    return {"policy_id": pid, "next_run_at": None}


if __name__ == "__main__":
    import uvicorn

    base.install()
    db.fetchone = fetchone
    view.sched.get_policy, view.sched.preview, view.sched.save_policy = get_policy, preview, save_policy

    @web.app.get("/__test/policy")
    async def seed(repeat: str, max_hours: int, window_minutes: int, max_failures: int):
        STORE["saves"] = 0
        STORE["policy"] = dict(view.NEW_POLICY, id=7, name="Sample policy", repeat=repeat, max_hours=max_hours,
                               window_minutes=window_minutes, max_failures=max_failures)
        return {"ok": True}

    @web.app.get("/__test/saved-policy")
    async def saved():
        p = STORE["policy"]
        keys = ("max_hours", "window_minutes", "max_failures")
        return {"saves": STORE["saves"], **{k: p[k] for k in keys}}

    uvicorn.run(web.app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8765)
