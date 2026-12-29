"""Retention for finished runs and their task output (issue #99).

A run is removed with its tasks (ON DELETE CASCADE). Only finished runs are
ever candidates: a run that is running, paused, or still has waiting, queued
or running tasks is never removed. The newest finished run is always kept.

Limits (0 turns one off; whichever is hit first applies). They are set on the
Settings > Backups page, which stores them in the settings table. A stored value
wins; until one is saved, the environment value applies:
  FLEETWRIGHT_RUN_RETENTION_DAYS  90  finished runs older than this are removed
  FLEETWRIGHT_RUN_MAX_MB          0   size cap on finished runs' task rows; oldest removed first

Size is measured with pg_column_size over each run's task rows (the log and result
text are most of it). Each cull is logged with how many runs it removed.
"""

from __future__ import annotations

import logging

from . import config, db

log = logging.getLogger("fleetwright.retention")

SETTING_DAYS = "retention_run_days"
SETTING_MB = "retention_run_max_mb"
MAX_DAYS = 36500
MAX_GB = 100000

# A run is a candidate only if it finished and none of its tasks is still pending.
# Kept as literal SQL (no f-strings): tests/test_sql_safety.py checks that.
_NEWEST_FINISHED = """(SELECT r2.id FROM runs r2
                        WHERE r2.status IN ('done', 'failed', 'aborted', 'stopped')
                        ORDER BY COALESCE(r2.finished_at, r2.created_at) DESC, r2.id DESC LIMIT 1)"""


def clean_days(value) -> int:
    """The keep period in days: a whole number, 1 to 36500."""
    try:
        n = int(str(value).strip())
    except ValueError:
        n = 0
    if not 1 <= n <= MAX_DAYS:
        raise ValueError(f"Give the keep period in days, 1 to {MAX_DAYS}.")
    return n


def clean_max_gb(value) -> int | None:
    """The size limit in GB: empty means no limit (None); otherwise a whole number, 1 to 100000."""
    if value is None or str(value).strip() == "":
        return None
    try:
        n = int(str(value).strip())
    except ValueError:
        n = 0
    if not 1 <= n <= MAX_GB:
        raise ValueError(f"Give the size limit in GB, 1 to {MAX_GB}, or leave it empty for no limit.")
    return n


async def limits() -> dict:
    """The effective limits: the saved values when set, else the environment values."""
    raw_days = await db.fetchval("SELECT value FROM settings WHERE key = %s", SETTING_DAYS)
    raw_mb = await db.fetchval("SELECT value FROM settings WHERE key = %s", SETTING_MB)
    return {"days": int(raw_days) if raw_days is not None else config.RUN_RETENTION_DAYS,
            "max_mb": int(raw_mb) if raw_mb is not None else config.RUN_MAX_MB}


async def save_limits(days: int, max_mb: int) -> None:
    for key, value in ((SETTING_DAYS, days), (SETTING_MB, max_mb)):
        await db.execute("""INSERT INTO settings (key, value) VALUES (%s, %s)
                            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value""", key, str(int(value)))


async def finished_bytes() -> int:
    """Bytes of task rows held by finished runs: what the size limit counts."""
    total = await db.fetchval("""SELECT COALESCE(SUM(pg_column_size(t.*)), 0)
                                   FROM tasks t JOIN runs r ON r.id = t.run_id
                                  WHERE r.status IN ('done', 'failed', 'aborted', 'stopped')""")
    return int(total or 0)


async def cull_runs(days: int | None = None, max_mb: int | None = None) -> dict:
    removed: dict[str, int] = {}
    if days is None or max_mb is None:
        current = await limits()
        days = current["days"] if days is None else days
        max_mb = current["max_mb"] if max_mb is None else max_mb
    max_bytes = max_mb * 1024 * 1024
    if days > 0:
        n = await db.execute("""
            DELETE FROM runs r
             WHERE r.status IN ('done', 'failed', 'aborted', 'stopped')
               AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.run_id = r.id
                                AND t.status IN ('waiting', 'queued', 'running'))
               AND COALESCE(r.finished_at, r.created_at) < NOW() - make_interval(days => %s)
               AND r.id <> """ + _NEWEST_FINISHED, days)
        if n:
            removed["older than the age limit"] = n
    if max_bytes > 0:
        n = await db.execute("""
            DELETE FROM runs WHERE id IN (
              SELECT id FROM (
                SELECT id, total,
                       COALESCE(SUM(bytes) OVER (ORDER BY ts, id
                                ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS before
                  FROM (
                    SELECT r.id, COALESCE(r.finished_at, r.created_at) AS ts,
                           COALESCE((SELECT SUM(pg_column_size(t.*)) FROM tasks t
                                      WHERE t.run_id = r.id), 0) AS bytes,
                           SUM(COALESCE((SELECT SUM(pg_column_size(t.*)) FROM tasks t
                                          WHERE t.run_id = r.id), 0)) OVER () AS total
                      FROM runs r
                     WHERE r.status IN ('done', 'failed', 'aborted', 'stopped')
                       AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.run_id = r.id
                                        AND t.status IN ('waiting', 'queued', 'running'))
                  ) sized
              ) ranked
               WHERE total > %s AND before < total - %s
                 AND id <> """ + _NEWEST_FINISHED + """
            )""", max_bytes, max_bytes)
        if n:
            removed["over the size limit"] = n
    for why, count in removed.items():
        log.info("retention: removed %d finished runs (%s)", count, why)
    return removed
