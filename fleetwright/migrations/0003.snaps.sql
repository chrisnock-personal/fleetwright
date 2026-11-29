-- depends: 0002.ubuntu-severity
-- Snap refreshes (issue #18): per-host management flag and snapd state, plus the
-- channel, restarted services and source columns on pending updates and history.

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS manage_snaps BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS snapd JSONB;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS snap_release_pending BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE pending_updates ADD COLUMN IF NOT EXISTS channel TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_updates ADD COLUMN IF NOT EXISTS snap_services TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE package_changes ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '';
