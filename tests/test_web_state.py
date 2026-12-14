"""The sign-in throttle and first-admin setup code live in Postgres, not in one web process (#22)."""

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fleetwright import web

ROOT = Path(__file__).resolve().parent.parent


class FakeDB:
    """Just enough of db.py to exercise the helpers, with state shared like Postgres is."""

    def __init__(self):
        self.failures = []
        self.settings = {}
        self.users = []
        self.statements = []
        self.conn = FakeConn(self)

    async def fetchone(self, sql, *args):
        self.statements.append((sql, args))
        if "COUNT(*) >=" in sql:
            key, window = args[1], args[2]
            assert args[0] in (web.FAILURE_LIMIT, web.ACCOUNT_FAILURE_LIMIT)
            assert window == web.FAILURE_WINDOW
            return {"blocked": len([at for at, k in self.failures if k == key and at > -window]) >= args[0]}
        if "SELECT value FROM settings" in sql:
            value = self.settings.get(args[0])
            return {"value": value} if value is not None else None
        raise AssertionError(f"unexpected fetchone: {sql}")

    async def fetchval(self, sql, *args):
        self.statements.append((sql, args))
        if "SELECT EXISTS (SELECT 1 FROM users)" in sql:
            return bool(self.users)
        if "INSERT INTO settings" in sql:
            key, value = args
            if key in self.settings:
                return None
            self.settings[key] = value
            return value
        raise AssertionError(f"unexpected fetchval: {sql}")

    async def execute(self, sql, *args):
        self.statements.append((sql, args))
        if "WITH pruned" in sql:
            key, window, _ = args
            self.failures = [(at, k) for at, k in self.failures if not (k == key and at < -window)]
            self.failures.append((0, key))
            return 1
        if "DELETE FROM sign_in_failures" in sql:
            self.failures = [(at, k) for at, k in self.failures if k != args[0]]
            return len(self.failures)
        if "DELETE FROM settings" in sql:
            return 1 if self.settings.pop(args[0], None) is not None else 0
        raise AssertionError(f"unexpected execute: {sql}")

    @asynccontextmanager
    async def transaction(self):
        yield self.conn


class FakeConn:
    def __init__(self, db):
        self.db = db

    async def execute(self, sql, *args):
        self.db.statements.append((sql, args))
        if "pg_advisory_xact_lock" in sql:
            return _Cursor(None)
        if "SELECT EXISTS (SELECT 1 FROM users)" in sql:
            return _Cursor({"any_user": bool(self.db.users)})
        if "INSERT INTO users" in sql:
            (email, name, password_hash), = args   # psycopg takes one parameter tuple
            self.db.users.append({"id": len(self.db.users) + 1, "email": email.lower(), "name": name,
                                  "password_hash": password_hash})
            return _Cursor({"id": len(self.db.users)})
        raise AssertionError(f"unexpected transaction statement: {sql}")


class _Cursor:
    def __init__(self, row):
        self.row = row

    async def fetchone(self):
        return self.row


def _fake_db(monkeypatch):
    fake = FakeDB()
    for name in ("fetchone", "fetchval", "execute", "transaction"):
        monkeypatch.setattr(web.db, name, getattr(fake, name))
    return fake


def test_no_sign_in_state_is_kept_in_web_process_memory():
    assert not hasattr(web, "_failures")
    assert not hasattr(web, "_setup_code")
    migrations = "".join(p.read_text() for p in (ROOT / "fleetwright" / "migrations").glob("*.sql"))
    assert "CREATE TABLE IF NOT EXISTS sign_in_failures" in migrations
    assert "CREATE INDEX IF NOT EXISTS idx_sign_in_failures" in migrations


def test_throttle_counts_failures_in_postgres_and_success_clears_them(monkeypatch):
    fake = _fake_db(monkeypatch)
    key = "10.0.0.1|vic@example.com"

    async def check():
        for _ in range(web.FAILURE_LIMIT):
            assert not await web._throttled(key)
            await web._record_failure(key)
        assert await web._throttled(key)
        await web._clear_failures(key)
        assert not await web._throttled(key)

    asyncio.run(check())
    inserts = [sql for sql, _ in fake.statements if "INSERT INTO sign_in_failures" in sql]
    assert inserts and "WITH pruned" in inserts[0]
    assert any("DELETE FROM sign_in_failures" in sql for sql, _ in fake.statements)


def test_setup_code_is_stored_and_reused_by_every_process(monkeypatch):
    fake = _fake_db(monkeypatch)
    codes = iter(["aa-aa-aa", "bb-bb-bb"])

    async def check():
        first = await web._the_setup_code()
        second = await web._the_setup_code()
        assert first == second == "aa-aa-aa"
        assert fake.settings[web.SETUP_CODE_KEY] == first
        await web.db.execute("DELETE FROM settings WHERE key = %s", web.SETUP_CODE_KEY)
        fake.users.append({"id": 1})
        assert await web._the_setup_code() == ""   # no code needed once someone has signed up

    monkeypatch.setattr(web, "_new_setup_code", lambda: next(codes))
    asyncio.run(check())


def test_only_one_process_creates_the_first_admin(monkeypatch):
    fake = _fake_db(monkeypatch)

    async def check():
        assert await web._create_first_admin("Vic", "Vic@Example.com", "hash") == 1
        assert await web._create_first_admin("Other", "other@example.com", "hash") is None

    asyncio.run(check())
    assert len(fake.users) == 1 and fake.users[0]["email"] == "vic@example.com"
    assert any("pg_advisory_xact_lock" in sql for sql, _ in fake.statements)


def test_login_state_migration_is_loaded():
    from yoyo import read_migrations

    from fleetwright import db

    assert "0006.login-state" in {m.id for m in read_migrations(str(db.MIGRATIONS_DIR))}
