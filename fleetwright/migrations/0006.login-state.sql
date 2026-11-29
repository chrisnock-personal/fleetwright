-- depends: 0005.phased-updates
-- Failed sign-ins shared by all web processes (issue #22). The first-admin
-- setup code lives in settings under 'setup_code'; old failures are pruned as
-- new ones arrive.

CREATE TABLE IF NOT EXISTS sign_in_failures (
    key     TEXT NOT NULL,
    at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sign_in_failures ON sign_in_failures (key, at);
