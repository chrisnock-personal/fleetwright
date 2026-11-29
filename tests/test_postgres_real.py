"""Regressions that a mocked connection cannot catch (#74, #76).

Set TEST_DATABASE_URL to a throwaway Postgres database to run these. CI provides
one; locally: podman run --rm -d -p 55432:5432 -e POSTGRES_PASSWORD=fwtest
postgres:16 and TEST_DATABASE_URL=postgresql://postgres:fwtest@localhost:55432/postgres.
"""

import asyncio
import os

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import dict_row

from fleetwright import config, db, fleet, web


@pytest.fixture
def pg(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL is not set; no real Postgres to test against")

    monkeypatch.setattr(config, "DATABASE_URL", url)
    # psycopg_pool binds workers to the loop that opened it: keep setup, test and
    # teardown on one loop rather than a separate asyncio.run() for each.
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(asyncio.to_thread(db._apply_migrations, url))
        with psycopg.connect(url, autocommit=True, row_factory=dict_row) as raw:
            names = [r["tablename"] for r in raw.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename NOT LIKE '\\_yoyo%' ORDER BY tablename").fetchall()]
            if names:
                raw.execute(sql.SQL("TRUNCATE TABLE {} RESTART IDENTITY CASCADE").format(
                    sql.SQL(", ").join(sql.Identifier(n) for n in names)))
        loop.run_until_complete(db.open_pool())
        yield loop
    finally:
        loop.run_until_complete(db.close_pool())
        loop.close()


def test_first_admin_is_created_against_real_postgres(pg):
    async def check():
        uid = await web._create_first_admin("Vic", "Vic@Example.com", "hash")
        assert uid == 1
        assert await db.fetch("SELECT email, name, role FROM users") == [
            {"email": "vic@example.com", "name": "Vic", "role": "admin"}]
        # The advisory lock still lets only one process create the first admin.
        assert await web._create_first_admin("Other", "other@example.com", "hash") is None
        assert await db.fetchval("SELECT COUNT(*) FROM users") == 1

    pg.run_until_complete(check())


def test_unowned_hold_is_persisted_and_notified_once_against_real_postgres(pg):
    async def check():
        host_id = await db.fetchval("INSERT INTO hosts (name, mode) VALUES ('hold-host', 'ssh') RETURNING id")
        await db.execute("INSERT INTO notify_channels (name, kind, events) VALUES ('qa', 'webhook', %s)",
                         ["snapd.unowned_hold"])
        result = {"snapd": {"present": True, "unowned_hold": True,
                            "release": {"requested": False, "released": True}}}

        await fleet.record_scan(host_id, result)
        host = await db.fetchone("SELECT snapd, unowned_hold_notified FROM hosts WHERE id = %s", host_id)
        assert host["snapd"]["unowned_hold"] is True
        assert host["unowned_hold_notified"] is True
        outbox = await db.fetch("SELECT event, subject, link FROM notify_outbox")
        assert len(outbox) == 1
        assert outbox[0]["event"] == "snapd.unowned_hold"
        assert "hold-host" in outbox[0]["subject"] and f"/hosts/{host_id}" in outbox[0]["link"]

        # The UPDATE's RETURNING set is empty the second time: no repeat notice.
        await fleet.record_scan(host_id, result)
        assert await db.fetchval("SELECT COUNT(*) FROM notify_outbox") == 1

    pg.run_until_complete(check())
