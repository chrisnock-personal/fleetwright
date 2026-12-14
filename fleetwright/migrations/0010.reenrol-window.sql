-- depends: 0009.session-version
-- Allow re-enrolment (#86) opens a window that closes 24 hours after the admin
-- clicks it. Hosts whose token was cleared before this migration have no window,
-- so an enrolment can't take them over until an admin clicks again.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS reenrol_until TIMESTAMPTZ;
