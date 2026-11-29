-- depends: 0006.login-state
-- "As soon as released" policies (issue #11): a critical security update found
-- by a scan can start a run within max_hours instead of waiting for a window.
-- Dispatches are claimed per update so two workers cannot start two runs.

-- Old rows existed before ASAP policies existed: backfill them as stale so a
-- deploy doesn't make every pending critical update look freshly released.
ALTER TABLE pending_updates ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ;
UPDATE pending_updates SET first_seen_at = NOW() - INTERVAL '1 year' WHERE first_seen_at IS NULL;
ALTER TABLE pending_updates ALTER COLUMN first_seen_at SET DEFAULT NOW();
ALTER TABLE pending_updates ALTER COLUMN first_seen_at SET NOT NULL;

ALTER TABLE policies ADD COLUMN IF NOT EXISTS max_hours INTEGER NOT NULL DEFAULT 4;
CREATE INDEX IF NOT EXISTS idx_pending_critical_seen ON pending_updates (first_seen_at) WHERE severity = 'critical';
CREATE TABLE IF NOT EXISTS asap_dispatches (
    policy_id     INTEGER NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    host_id       INTEGER NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    arch          TEXT NOT NULL DEFAULT '',
    dispatched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (policy_id, host_id, name, arch)
);
