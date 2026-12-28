-- An optional URL per group that must answer before a patched host counts as done (#92).
ALTER TABLE groups ADD COLUMN health_url TEXT NOT NULL DEFAULT '';
ALTER TABLE groups ADD COLUMN health_timeout INT NOT NULL DEFAULT 30;
ALTER TABLE groups ADD COLUMN health_retries INT NOT NULL DEFAULT 3;
ALTER TABLE groups ADD COLUMN health_stop BOOLEAN NOT NULL DEFAULT TRUE;
