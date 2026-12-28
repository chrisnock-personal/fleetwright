-- How long a host has needed a reboot (#96), and whether that was already reported.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS reboot_required_since TIMESTAMPTZ;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS reboot_notified BOOLEAN NOT NULL DEFAULT FALSE;
-- Hosts already flagged start counting from the upgrade: when they were first flagged isn't known.
UPDATE hosts SET reboot_required_since = NOW() WHERE reboot_required AND reboot_required_since IS NULL;
