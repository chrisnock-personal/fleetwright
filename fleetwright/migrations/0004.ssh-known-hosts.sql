-- depends: 0003.snaps
-- Admin-pasted ssh-keyscan host keys (issue #15): checked on every SSH
-- connection. Empty: keep pinning the key on first contact.

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS ssh_known_hosts TEXT[] NOT NULL DEFAULT '{}';
