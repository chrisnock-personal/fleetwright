-- depends: 0007.asap-policies
-- An indefinite snap hold without FleetWright's marker is reported, not adopted
-- (#73 review, Stamp's #66 rule): turning management off must not release an
-- admin's own hold. Only hosts that were already managed before markers existed
-- get one chance to adopt their legacy hold.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS snap_legacy_adopt_pending BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS snap_unowned_release_pending BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS unowned_hold_notified BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE hosts SET snap_legacy_adopt_pending = TRUE WHERE manage_snaps;

-- Make the new, actionable event visible to channels set up before it existed.
UPDATE notify_channels SET events = events || ARRAY['snapd.unowned_hold']::text[]
WHERE enabled AND NOT 'snapd.unowned_hold' = ANY(events);
