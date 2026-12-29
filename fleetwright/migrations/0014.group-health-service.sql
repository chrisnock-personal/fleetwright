-- The service a group's health check asks each patched host about, by name (#92).
ALTER TABLE groups ADD COLUMN health_service TEXT NOT NULL DEFAULT '';
