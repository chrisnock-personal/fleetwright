"""Schema migrations: a real versioned tool replaces the old idempotent schema.sql.

These tests need no database. They check that the initial migration still covers
every object the app uses, that yoyo can parse it, and that startup runs pending
migrations under the advisory lock shared with older images.
"""

import asyncio
from contextlib import contextmanager
from pathlib import Path

import pytest
from yoyo import read_migrations

from fleetwright import db

ROOT = Path(__file__).resolve().parent.parent
URL = "postgresql://fw:pw@db:5432/fleetwright?sslmode=require"


class FakeBackend:
    def __init__(self, pending):
        self.pending = pending
        self.events = []

    @contextmanager
    def lock(self, timeout=None):
        self.events.append(("lock", timeout))
        yield
        self.events.append(("unlock",))

    def to_apply(self, migrations):
        self.events.append(("to_apply", migrations))
        return self.pending

    def apply_migrations(self, pending):
        self.events.append(("apply", list(pending)))


class FakeConnection:
    def __init__(self, calls):
        self.calls = calls

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, sql, args=None):
        self.calls.append((sql, args))


def test_schema_sql_is_gone():
    assert not (ROOT / "fleetwright" / "schema.sql").exists()
    assert "schema_sha256" not in (ROOT / "fleetwright" / "db.py").read_text()


def test_initial_migration_covers_the_schema():
    sql = (db.MIGRATIONS_DIR / "0001.initial-schema.sql").read_text()
    tables = {
        "users", "audit_log", "settings", "ssh_credentials", "groups", "hosts",
        "pending_updates", "enroll_tokens", "policies", "runs", "tasks",
        "package_changes", "bookings", "notify_channels", "notify_outbox",
        "api_tokens", "api_idempotency",
    }
    indexes = {
        "idx_hosts_group", "idx_hosts_machine", "idx_hosts_instance", "idx_hosts_tags",
        "idx_pending_security", "idx_pending_critical", "idx_pending_name_trgm",
        "idx_pending_advisory_trgm", "idx_runs_status", "idx_tasks_queue",
        "idx_tasks_run", "idx_tasks_host", "idx_changes_host", "idx_changes_at",
        "idx_changes_task", "idx_bookings_window", "idx_outbox_due",
    }
    host_columns = {
        "machine_id", "instance_id", "auto_updates", "os_holds", "agent_bundle",
        "agent_tls_pin", "hostname", "unreachable_notified",
    }
    for table in tables:
        assert f"CREATE TABLE IF NOT EXISTS {table} (" in sql
    for index in indexes:
        assert f"CREATE INDEX IF NOT EXISTS {index}" in sql
    for column in host_columns:
        assert f"ALTER TABLE hosts ADD COLUMN IF NOT EXISTS {column}" in sql
    assert "ALTER TABLE api_idempotency ALTER COLUMN response DROP NOT NULL" in sql
    assert "ALTER TABLE api_idempotency ADD COLUMN IF NOT EXISTS claim" in sql
    assert "CREATE EXTENSION IF NOT EXISTS pg_trgm" in sql


def test_yoyo_loads_every_sql_migration():
    migrations = read_migrations(str(db.MIGRATIONS_DIR))
    ids = {m.id for m in migrations}
    # 0007 (issue #11), 0008 (#73), 0009 (#81) and 0010 (#86) stack on 0006; 0011 is #94, 0012 is #92, 0013 is #96.
    assert ids == {"0001.initial-schema", "0002.ubuntu-severity", "0003.snaps",
                   "0004.ssh-known-hosts", "0005.phased-updates", "0006.login-state",
                   "0007.asap-policies", "0008.snap-hold-ownership", "0009.session-version",
                   "0010.reenrol-window", "0011.security-since", "0012.group-health-check",
                   "0013.reboot-required-since", "0014.group-health-service"}
    assert not list(db.MIGRATIONS_DIR.glob("*.rollback.sql"))  # forward-only by design
    for migration in migrations:
        migration.load()
        assert migration.steps
        assert migration.use_transactions
        # The chained dependencies must all be present in this stack.
        for dep in migration.depends:
            assert dep.id in ids


@pytest.mark.parametrize("url,expected", [
    (URL, "postgresql+psycopg://fw:pw@db:5432/fleetwright?sslmode=require"),
    ("postgres://fw:pw@db/fleetwright", "postgresql+psycopg://fw:pw@db/fleetwright"),
    ("postgresql+psycopg://fw:pw@db/fleetwright", "postgresql+psycopg://fw:pw@db/fleetwright"),
])
def test_yoyo_uses_the_psycopg3_driver(url, expected):
    assert db._yoyo_database_url(url) == expected


def test_yoyo_refuses_a_non_postgres_url():
    with pytest.raises(ValueError, match="unsupported database URL scheme"):
        db._yoyo_database_url("sqlite:///fleetwright.sqlite")


def test_pending_migrations_are_applied_under_yoyos_lock(monkeypatch):
    pending = ["0002.example"]
    backend = FakeBackend(pending)
    seen_urls, seen_paths = [], []
    monkeypatch.setattr(db, "get_backend", lambda url: seen_urls.append(url) or backend)
    monkeypatch.setattr(db, "read_migrations", lambda path: seen_paths.append(path) or ["all migrations"])

    applied = db._apply_migrations(URL)

    assert applied == 1
    assert seen_urls == ["postgresql+psycopg://fw:pw@db:5432/fleetwright?sslmode=require"]
    assert seen_paths == [str(db.MIGRATIONS_DIR)]
    assert backend.events == [("lock", 60), ("to_apply", ["all migrations"]),
                              ("apply", pending), ("unlock",)]


def test_an_up_to_date_database_applies_nothing(monkeypatch):
    backend = FakeBackend([])
    monkeypatch.setattr(db, "get_backend", lambda url: backend)
    monkeypatch.setattr(db, "read_migrations", lambda path: [])

    assert db._apply_migrations(URL) == 0
    assert [event[0] for event in backend.events] == ["lock", "to_apply", "unlock"]


def test_migrate_serialises_web_and_worker_starts(monkeypatch):
    calls = []
    pool = type("Pool", (), {"connection": lambda self: FakeConnection(calls)})()
    monkeypatch.setattr(db, "pool", lambda: pool)
    called = []
    monkeypatch.setattr(db, "_apply_migrations", lambda url: called.append(url) or 2)

    asyncio.run(db.migrate())

    assert called == [db.config.DATABASE_URL]
    assert calls == [(db._LOCK_SQL, (db.MIGRATION_LOCK,)), (db._UNLOCK_SQL, (db.MIGRATION_LOCK,))]


def test_migrate_releases_the_lock_when_a_migration_fails(monkeypatch):
    calls = []
    pool = type("Pool", (), {"connection": lambda self: FakeConnection(calls)})()
    monkeypatch.setattr(db, "pool", lambda: pool)

    def fail(_url):
        raise RuntimeError("migration failed")

    monkeypatch.setattr(db, "_apply_migrations", fail)
    with pytest.raises(RuntimeError, match="migration failed"):
        asyncio.run(db.migrate())

    assert calls[-1] == (db._UNLOCK_SQL, (db.MIGRATION_LOCK,))
