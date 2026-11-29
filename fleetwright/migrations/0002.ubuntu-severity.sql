-- depends: 0001.initial-schema
-- Ubuntu security severities (issue #13): the release codename on the host and
-- the source package name on a pending update, so CVE data can be looked up.

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS os_codename TEXT;
ALTER TABLE pending_updates ADD COLUMN IF NOT EXISTS source_pkg TEXT NOT NULL DEFAULT '';
