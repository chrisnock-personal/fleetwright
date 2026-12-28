-- When a package first had a security update waiting (#94). Unlike first_seen_at it
-- survives a newer version being offered, so the compliance report's "overdue" clock
-- doesn't restart while the host stays unpatched.
ALTER TABLE pending_updates ADD COLUMN IF NOT EXISTS security_since TIMESTAMPTZ;
UPDATE pending_updates SET security_since = first_seen_at WHERE is_security AND security_since IS NULL;
