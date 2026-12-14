-- depends: 0008.snap-hold-ownership
-- Sign-in sessions are signed cookies that last 14 days (#81). Each holds the
-- user's session_version from when it was made; raising the version (a password
-- set from a setup link, a new setup link, signing out) ends every older session,
-- including copies of the cookie. Existing cookies carry no version and count as
-- 0, so upgrading signs nobody out.
ALTER TABLE users ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0;
