"""Retention for finished runs and their task output (issue #99).

A run is removed with its tasks (ON DELETE CASCADE). Only finished runs are
ever candidates: a run that is running, paused, or still has waiting, queued
or running tasks is never removed. The newest finished run is always kept.

Limits (0 turns one off; whichever is hit first applies):
  FLEETWRIGHT_RUN_RETENTION_DAYS  365   finished runs older than this are removed
  FLEETWRIGHT_RUN_MAX_MB          2048  size cap on finished runs' task rows; oldest removed first

Size is measured with pg_column_size over each run's task rows (the log and result
text are most of it). Each cull is logged with how many runs it removed.
"""

from __future__ import annotations

import logging

from . import config, db

log = logging.getLogger("fleetwright.retention")

# A run is a candidate only if it finished and none of its tasks is still pending.
# Kept as literal SQL (no f-strings): tests/test_sql_safety.py checks that.
_NEWEST_FINISHED = """(SELECT r2.id FROM runs r2
                        WHERE r2.status IN ('done', 'failed', 'aborted', 'stopped')
                        ORDER BY COALESCE(r2.finished_at, r2.created_at) DESC, r2.id DESC LIMIT 1)"""


async def cull_runs() -> dict:
    removed: dict[str, int] = {}
    days = config.RUN_RETENTION_DAYS
    max_bytes = config.RUN_MAX_MB * 1024 * 1024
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
