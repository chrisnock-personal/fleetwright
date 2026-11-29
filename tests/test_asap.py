"""ASAP policies (#11): critical updates found by a scan start a run at once."""

import asyncio
from datetime import datetime, timedelta, timezone

from fleetwright import fleet

POLICY = {
    "id": 3, "name": "Critical fast", "repeat": "asap", "max_hours": 4, "enabled": True,
    "target": {"all": True}, "selection": {"mode": "kinds", "kinds": ["security"]},
    "batch_size": 0, "batch_percent": 10, "canary": False, "max_failures": 2,
    "reboot": "if_needed", "next_run_at": None,
}
ROWS = [
    {"host_id": 1, "name": "openssl", "arch": "amd64"},
    {"host_id": 2, "name": "curl", "arch": "aarch64"},
]


def _run(monkeypatch, *, active=None, rows=None, claimed=2, host_ids=(1, 2)):
    """Fake the DB and run creation; return the call log."""
    log = {"fetch": [], "execute": [], "runs": []}

    async def fetchone(sql, *args):
        log["fetchone_sql"] = sql
        return active

    async def fetch(sql, *args):
        log["fetch"].append((sql, args))
        return rows if rows is not None else ROWS

    async def execute(sql, *args):
        log["execute"].append((sql, args))
        return claimed

    async def resolve(target):
        log["target"] = target
        return list(host_ids)

    async def create_run(**kwargs):
        log["runs"].append(kwargs)
        return 42

    monkeypatch.setattr(fleet.db, "fetchone", fetchone)
    monkeypatch.setattr(fleet.db, "fetch", fetch)
    monkeypatch.setattr(fleet.db, "execute", execute)
    monkeypatch.setattr(fleet, "resolve_target", resolve)
    monkeypatch.setattr(fleet, "create_run", create_run)
    return log


def test_asap_creates_one_run_for_recent_critical_updates(monkeypatch):
    log = _run(monkeypatch)
    t = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
    asyncio.run(fleet.schedule_asap(POLICY, t))
    assert len(log["runs"]) == 1
    run = log["runs"][0]
    assert run["kind"] == "apply" and run["title"] == "Critical fast: critical"
    assert run["host_ids"] == [1, 2] and run["policy_id"] == 3
    assert run["window_end"] == t + timedelta(hours=4)
    assert "severity = 'critical'" in log["fetch"][0][0]
    assert "first_seen_at >= NOW()" in log["fetch"][0][0]
    assert log["fetch"][0][1] == ([1, 2], 4, 3)
    # Claimed per update, so a second ticker cannot start a second run.
    assert "ON CONFLICT DO NOTHING" in log["execute"][0][0]
    assert log["execute"][0][1][0][0] == (3, 1, "openssl", "amd64")
    assert any("last_run_id" in sql for sql, _ in log["execute"])


def test_asap_skips_while_a_run_is_active(monkeypatch):
    log = _run(monkeypatch, active={"id": 7})
    asyncio.run(fleet.schedule_asap(POLICY, datetime.now(timezone.utc)))
    assert log["runs"] == [] and log["fetch"] == [] and log["execute"] == []


def test_asap_skips_when_another_worker_claimed_the_updates(monkeypatch):
    log = _run(monkeypatch, claimed=0)
    asyncio.run(fleet.schedule_asap(POLICY, datetime.now(timezone.utc)))
    assert log["runs"] == []


def test_asap_skips_with_no_matching_hosts(monkeypatch):
    log = _run(monkeypatch, host_ids=())
    asyncio.run(fleet.schedule_asap(POLICY, datetime.now(timezone.utc)))
    assert log["runs"] == [] and log["fetch"] == []


def test_rescan_keeps_first_seen_for_unchanged_updates(monkeypatch):
    """A repeat scan must not restart the ASAP deadline (#11)."""
    from datetime import timedelta

    old = datetime(2026, 11, 29, 9, 0, tzinfo=timezone.utc)
    inserts = []

    async def fetch(sql, *args):
        if "first_seen_at" in sql:
            return [{"name": "openssl", "arch": "amd64", "available": "2", "first_seen_at": old},
                    {"name": "curl", "arch": "amd64", "available": "7", "first_seen_at": old}]
        return [{"name": "openssl", "advisory": "A-1"}]

    class Cur:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def executemany(self, sql, rows):
            inserts.extend(rows)

    class Conn:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def execute(self, *args):
            pass

        def cursor(self):
            return Cur()

    class Tx:
        async def __aenter__(self):
            return Conn()

        async def __aexit__(self, *exc):
            return False

    async def fetchval(*args):
        return "h1"

    async def emit(*args, **kwargs):
        pass

    monkeypatch.setattr(fleet.db, "fetch", fetch)
    monkeypatch.setattr(fleet.db, "transaction", lambda: Tx())
    monkeypatch.setattr(fleet.db, "fetchval", fetchval)
    monkeypatch.setattr(fleet.notify, "emit", emit)
    asyncio.run(fleet.record_scan(1, {"pending": [
        {"name": "openssl", "arch": "amd64", "available": "2", "severity": "important"},
        {"name": "curl", "arch": "amd64", "available": "8", "severity": "critical", "current": "7"},
    ]}))
    assert len(inserts) == 2
    assert inserts[0][-1] == old                       # same version: deadline unchanged
    assert inserts[1][-1] > datetime.now(timezone.utc) - timedelta(minutes=1)  # new version: fresh


def test_schedule_tick_routes_asap_policies(monkeypatch):
    calls = []

    async def fetch(sql, *args):
        return [POLICY] if "FROM policies" in sql else []

    monkeypatch.setattr(fleet.db, "fetch", fetch)

    async def record(p, t):
        calls.append(p["id"])

    monkeypatch.setattr(fleet, "schedule_asap", record)
    monkeypatch.setattr(fleet, "next_run", lambda *a: (_ for _ in ()).throw(
        AssertionError("an ASAP policy must not be given a calendar slot")))
    asyncio.run(fleet.schedule_tick())
    assert calls == [3]


def test_asap_migration_is_loaded():
    from yoyo import read_migrations

    from fleetwright import db

    assert "0007.asap-policies" in {m.id for m in read_migrations(str(db.MIGRATIONS_DIR))}
