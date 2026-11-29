# Database migrations

FleetWright's Postgres schema is managed by [yoyo-migrations](https://ollycope.com/software/yoyo/latest/),
not by an idempotent `schema.sql`. The migrations are plain SQL files in
`fleetwright/migrations/`, shipped in the image with the app. Both the web
process and the worker call `db.migrate()` at startup; it takes the advisory
lock the old `schema.sql` path used, and yoyo takes its own `yoyo_lock`, so
concurrent starts (including a rolling deploy with older images) cannot run
DDL at the same time.

A fresh database and an upgraded one go through the same list. `0001.initial-schema.sql`
is a baseline: it is safe to replay on databases created by earlier versions,
because every statement is `IF NOT EXISTS` or otherwise a no-op. Later
migrations can be ordinary, non-idempotent changes; yoyo records each applied
migration in `_yoyo_migration`, so they run exactly once. The old
`settings.schema_sha256` row, if present, is left alone but no longer read.

## Adding a schema change

1. **Do not edit a migration that has shipped.** Yoyo identifies a migration
   by its filename; editing one won't rerun it and makes history unreliable.
2. Add a file like `0002.add-widget-column.sql` in `fleetwright/migrations/`.
   Numbering keeps the order obvious; yoyo also applies dependencies first.
   Except for the baseline, start the file with a dependency comment:
   `-- depends: 0001.initial-schema`.
3. Prefer additive, online-safe SQL: `ADD COLUMN` with a default, new indexes
   and new tables. Avoid dropping columns or tables in a release that old
   images may still be running. Large indexes can be built outside a
   transaction with a `-- transactional: false` directive and
   `CREATE INDEX CONCURRENTLY`.
4. Add or update unit tests for any new object the app relies on, as
   `tests/test_migrations.py` does for the baseline.

There are deliberately **no `.rollback.sql` files**: migrations are forward
only. If a release has to be undone, restore the encrypted backup rather than
dropping tables; see [the README](../README.md#backups-and-the-secret-key).
Take a backup before upgrading to a release that adds migrations.

If a process is killed in the middle of a migration, yoyo can leave a row in
`yoyo_lock`; later starts wait 60 seconds for it and then fail. Once no
FleetWright process is running, clear it with
`yoyo --no-config-file break-lock -d '…'` (same database URL as below) and
start again.

## Inspecting migrations

With a local database and the dev requirements installed:

```bash
yoyo --no-config-file list -d 'postgresql+psycopg://fleetwright:fleetwright@localhost/fleetwright' \
    fleetwright/migrations
yoyo --no-config-file apply -b -d 'postgresql+psycopg://fleetwright:fleetwright@localhost/fleetwright' \
    fleetwright/migrations
```

`list` marks applied migrations with `A` and pending ones with `U`. Startup
uses the same tool, with the `postgresql+psycopg` scheme so it uses the
psycopg 3 driver the project already installs. Logs say how many migrations
were applied; on an up-to-date database that number is `0`.
