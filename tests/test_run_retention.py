"""Retention for finished runs and their task output (issue #99).

Needs a real Postgres: set TEST_DATABASE_URL to a throwaway database (see
test_postgres_real.py). The tables are truncated before each test.
"""

import asyncio
import os
import secrets

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import dict_row

from fleetwright import config, db, retention


@pytest.fixture
def pg(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL is not set; no real Postgres to test against")
    monkeypatch.setattr(config, "DATABASE_URL", url)
    monkeypatch.setattr(config, "RUN_RETENTION_DAYS", 365)
    monkeypatch.setattr(config, "RUN_MAX_MB", 0)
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
        yield loop, url
    finally:
        loop.run_until_complete(db.close_pool())
        loop.close()


def _run(loop, url, days_ago, status="done", task_status="done", log=""):
    with psycopg.connect(url, autocommit=True) as raw:
        host = raw.execute("INSERT INTO hosts (name, mode) VALUES (%s, 'ssh') RETURNING id",
                           (f"h-{secrets.token_hex(4)}",)).fetchone()[0]
        run = raw.execute(
            """INSERT INTO runs (kind, title, created_by, status, finished_at)
               VALUES ('apply', 't', 'me', %s, NOW() - make_interval(days => %s)) RETURNING id""",
            (status, days_ago)).fetchone()[0]
        raw.execute("INSERT INTO tasks (run_id, host_id, op, status, log) VALUES (%s, %s, 'apply', %s, %s)",
                    (run, host, task_status, log))
    return run


def _ids(url):
    with psycopg.connect(url, autocommit=True) as raw:
        return {r[0] for r in raw.execute("SELECT id FROM runs").fetchall()}


def _cull(loop):
    return loop.run_until_complete(retention.cull_runs())


def test_finished_run_past_a_year_is_removed_with_its_tasks(pg):
    loop, url = pg
    old = _run(loop, url, 400)
    recent = _run(loop, url, 10)
    _cull(loop)
    assert _ids(url) == {recent}
    with psycopg.connect(url, autocommit=True) as raw:
        assert raw.execute("SELECT count(*) FROM tasks WHERE run_id = %s", (old,)).fetchone()[0] == 0


def test_running_paused_and_pending_runs_are_never_removed(pg):
    loop, url = pg
    running = _run(loop, url, 400, status="running", task_status="running")
    paused = _run(loop, url, 400, status="paused", task_status="done")
    waiting_task = _run(loop, url, 400, status="done", task_status="queued")
    newest = _run(loop, url, 1)
    _cull(loop)
    assert _ids(url) == {running, paused, waiting_task, newest}


def test_newest_finished_run_is_kept_even_when_old(pg):
    loop, url = pg
    only = _run(loop, url, 800)
    _cull(loop)
    assert _ids(url) == {only}


def test_size_cap_removes_oldest_finished_runs_first_and_keeps_newest(pg, monkeypatch):
    loop, url = pg
    monkeypatch.setattr(config, "RUN_RETENTION_DAYS", 0)
    monkeypatch.setattr(config, "RUN_MAX_MB", 1)
    # Random hex compresses to about half, so each run stores over 1 MB on its own:
    # removing the oldest is not enough, the middle one has to go too.
    _run(loop, url, 30, log=secrets.token_hex(1_500_000))  # oldest: removed
    _run(loop, url, 20, log=secrets.token_hex(1_500_000))  # middle: removed
    newest = _run(loop, url, 10, log=secrets.token_hex(1_500_000))
    _cull(loop)
    assert _ids(url) == {newest}


def test_zero_limits_turn_culling_off(pg, monkeypatch):
    loop, url = pg
    monkeypatch.setattr(config, "RUN_RETENTION_DAYS", 0)
    monkeypatch.setattr(config, "RUN_MAX_MB", 0)
    old = _run(loop, url, 900)
    newer = _run(loop, url, 5)
    assert _cull(loop) == {}
    assert _ids(url) == {old, newer}


def test_limits_saved_on_the_page_win_over_the_environment(pg):
    loop, url = pg
    # The environment says 365 days; the saved choice says 30. The saved one applies.
    loop.run_until_complete(retention.save_limits(30, 0))
    assert loop.run_until_complete(retention.limits()) == {"days": 30, "max_mb": 0}
    _run(loop, url, 40)  # removed
    recent = _run(loop, url, 20)
    _cull(loop)
    assert _ids(url) == {recent}


def test_saved_size_limit_applies_when_no_limit_was_in_the_environment(pg, monkeypatch):
    loop, url = pg
    monkeypatch.setattr(config, "RUN_MAX_MB", 0)
    loop.run_until_complete(retention.save_limits(36500, 1))
    _run(loop, url, 30, log=secrets.token_hex(1_500_000))  # oldest: removed
    _run(loop, url, 20, log=secrets.token_hex(1_500_000))  # middle: removed
    newest = _run(loop, url, 10, log=secrets.token_hex(1_500_000))
    _cull(loop)
    assert _ids(url) == {newest}


def test_finished_bytes_counts_only_finished_runs(pg):
    loop, url = pg
    _run(loop, url, 5, status="running", task_status="running", log="x" * 200_000)
    assert loop.run_until_complete(retention.finished_bytes()) == 0
    _run(loop, url, 5, log="x" * 200_000)
    assert loop.run_until_complete(retention.finished_bytes()) > 0
