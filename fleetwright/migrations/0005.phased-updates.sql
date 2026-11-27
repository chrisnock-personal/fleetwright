-- depends: 0004.ssh-known-hosts
-- Upgrades Ubuntu is holding back from `apt upgrade` because of phased
-- rollout, from the last scan. Empty on other hosts; an older agent omits it.

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS phased_updates TEXT[] NOT NULL DEFAULT '{}';
