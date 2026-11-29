"""
db.py
~~~~~
Postgres access (psycopg 3, async). One pool per process.

The schema is a set of versioned SQL migrations in migrations/, applied at start
by yoyo-migrations. Postgres is also the job queue: workers claim tasks with
``FOR UPDATE SKIP LOCKED`` and are woken by NOTIFY.
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool
from yoyo import get_backend, read_migrations

from . import config

log = logging.getLogger("fleetwright.db")

_pool: Optional[AsyncConnectionPool] = None
MIGRATIONS_DIR = Path(__file__).parent / "migrations"
# The lock the old schema.sql path used: a rolling deploy can run old and new
# images at once, and both must not do DDL together.
MIGRATION_LOCK = 42424242
_LOCK_SQL = "SELECT pg_advisory_lock(%s)"
_UNLOCK_SQL = "SELECT pg_advisory_unlock(%s)"


async def open_pool(min_size: int = 1, max_size: int = 10) -> AsyncConnectionPool:
    global _pool
    if _pool is None:
        # jit=off: FleetWright's queries are short, and JIT compiling them cost more than
        # running them (the load test's package search: 104 ms with JIT, 8 ms without).
        _pool = AsyncConnectionPool(config.DATABASE_URL, min_size=min_size, max_size=max_size,
                                    kwargs={"row_factory": dict_row, "autocommit": True,
                                            "options": "-c jit=off"},
                                    open=False)
        await _pool.open(wait=True, timeout=60)
    return _pool


async def close_pool() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None


def pool() -> AsyncConnectionPool:
    if _pool is None:
        raise RuntimeError("database pool not opened")
    return _pool


def _yoyo_database_url(url: str) -> str:
    """Yoyo's default postgresql scheme uses psycopg2; this project has psycopg 3."""
    parts = urlsplit(url)
    if parts.scheme in ("postgresql", "postgres"):
        return urlunsplit(parts._replace(scheme="postgresql+psycopg"))
    if parts.scheme == "postgresql+psycopg":
        return url
    raise ValueError(f"unsupported database URL scheme {parts.scheme!r} for migrations")


def _apply_migrations(url: str) -> int:
    """Run pending yoyo migrations and return how many were applied. Blocking:
    called in a thread by migrate(), so the event loop stays free."""
    backend = get_backend(_yoyo_database_url(url))
    migrations = read_migrations(str(MIGRATIONS_DIR))
    with backend.lock(timeout=60):
        pending = backend.to_apply(migrations)
        if pending:
            backend.apply_migrations(pending)
        return len(pending)


async def migrate() -> None:
    """Bring the schema up to date, once. The web process and the worker both
    call this at start: the advisory lock keeps them from doing DDL together,
    and is the same lock older images used during a rolling deploy. Yoyo has
    its own lock too, for processes that only know about migrations."""
    async with pool().connection() as conn:
        await conn.execute(_LOCK_SQL, (MIGRATION_LOCK,))
        try:
            applied = await asyncio.to_thread(_apply_migrations, config.DATABASE_URL)
        finally:
            await conn.execute(_UNLOCK_SQL, (MIGRATION_LOCK,))
    log.info("database schema up to date (%d migrations applied)", applied)


@asynccontextmanager
async def transaction():
    async with pool().connection() as conn:
        async with conn.transaction():
            yield conn


async def fetch(sql: str, *args: Any) -> list[dict]:
    async with pool().connection() as conn:
        cur = await conn.execute(sql, args or None)
        return await cur.fetchall()


async def fetchone(sql: str, *args: Any) -> Optional[dict]:
    async with pool().connection() as conn:
        cur = await conn.execute(sql, args or None)
        return await cur.fetchone()


async def fetchval(sql: str, *args: Any) -> Any:
    row = await fetchone(sql, *args)
    return None if row is None else next(iter(row.values()))


async def execute(sql: str, *args: Any) -> int:
    async with pool().connection() as conn:
        cur = await conn.execute(sql, args or None)
        return cur.rowcount


async def notify(channel: str, payload: str = "") -> None:
    await execute("SELECT pg_notify(%s, %s)", channel, payload)


async def audit(actor: str, what: str) -> None:
    await execute("INSERT INTO audit_log (actor, what) VALUES (%s, %s)", actor, what)


def J(value: Any) -> Jsonb:
    return Jsonb(value)
