# FleetWright

[![CI](https://github.com/chrisnock-personal/fleetwright/actions/workflows/ci.yml/badge.svg)](https://github.com/chrisnock-personal/fleetwright/actions/workflows/ci.yml)

**FleetWright** keeps a fleet of Ubuntu, Debian, Fedora and RHEL-family (Rocky, Alma) servers up to date. It
reaches each host either through a small **agent** (a Python service that
connects out to FleetWright) or **agentless over SSH** with a stored key, and
runs the same update code either way. From one dashboard you can see what's
pending across the fleet, install updates by hand, book an install for a
maintenance window, or let **auto-install policies** apply chosen kinds of
update (security, kernel, bug fixes, enhancements) on a schedule. Every
package change is recorded.

Built for hundreds to thousands of hosts: Postgres is the job queue, workers
scale out, agents scan themselves, and updates roll out in batches with a
canary and a failure limit.

For an illustrated tour of every feature, see the
[project overview](https://github.com/chrisnock-personal/project-overviews/blob/main/fleetwright/README.md).

![The FleetWright overview: summary tiles, a card per group, recent runs, hosts updated per day and the fleet by operating system](docs/images/hero.png)

## Quick start

```bash
cp .env.example .env
# set FLEETWRIGHT_SECRET_KEY (openssl rand -hex 32) and FLEETWRIGHT_PUBLIC_URL
docker compose up -d          # or podman-compose up -d
docker compose logs web       # shows the one-time setup code
```

Open `https://<host>:8443`. The certificate is self-signed on first start, so
the browser warns once: check that the fingerprint matches the one in the
`web` log, then enter the setup code and create the first admin. Then:

1. **Settings → SSH keys**: generate or paste a key for agentless hosts.
2. **Hosts → Add SSH hosts**: one per line, `name address[:port]`.
3. Or **Settings → Agents**: create an enrolment token and run the install
   command it shows on each host. The agent is also packaged for PyPI
   (`pip install fleetwright-agent` once published) for hosts where pip is the better fit; see
   [agent/README.md](agent/README.md).

Ports: 8443 serves HTTPS (dashboard and agent gateway), 8080 only redirects
to it. Both are bound to localhost unless `HTTPS_EXPOSE` / `HTTP_EXPOSE` say
otherwise.

## How it works

```
 browser ──https──▶ web (FastAPI, Jinja)  ◀──wss── agents (Python, systemd, root)
                      │   agent gateway              scan on a timer, run tasks
                      ▼
                   Postgres  ◀── worker(s): SSH tasks, schedules, batches, scans
                      (hosts, pending updates,        │
                       runs, tasks, history,          └─ssh──▶ agentless hosts
                       policies, bookings)                     sudo <installed pkgops> <op>
```

- **`pkgops.py`** is all the apt/dnf work in one standard-library-only file:
  scan, choose, install, check for a reboot, reboot. The agent imports it;
  for SSH hosts the worker runs a root-owned copy installed on the host, with
  sudo limited to that one file. Ubuntu:
  `apt-get -s upgrade --with-new-pkgs`, security from the `-security` pocket.
  Ubuntu's phased updates are found by repeating the simulation with
  `APT::Get::Always-Include-Phased-Updates=true`; they stay out of the pending
  counts and are listed separately on the host page. Fedora:
  `dnf check-upgrade` plus `dnf advisory list --json` for type and
  severity, `dnf needs-restarting -r`.
- **Runs and tasks**: a run is split into one task per host, in batches (an
  optional canary host first). The worker opens the next batch when the
  current one finishes, stops when the failure limit is hit, and starts no
  new host once a maintenance window closes. Workers claim tasks with
  `FOR UPDATE SKIP LOCKED` and are woken by `NOTIFY`, so you can run several.
- **Health check after patching** (Settings › Groups › Health check): an
  optional http(s) address per group, asked by the server after each host is
  patched and rebooted, with a timeout and retries. A host only counts as done,
  and the next batch only starts, once it answers 2xx. A failure either stops
  the run or counts toward its failure limit.
- **Agents** keep one WebSocket open; they need no inbound port. They scan
  every `FLEETWRIGHT_SCAN_INTERVAL_MIN` (with jitter) and run only the
  operations pkgops offers, never arbitrary commands. Each keeps its own uuid
  in `/etc/fleetwright-agent/instance-id`, so containers from one image that
  share a machine id, hostname and boot id enrol as separate hosts. An
  enrolment token can't take over an existing host: a reinstall keeps its host
  only by sending the agent token it already holds (from
  `/etc/fleetwright-agent`), or after an admin uses *Allow re-enrolment* on the
  host's page. That window stays open 24 hours, and the host's page shows when
  it closes. Otherwise it is enrolled as a new host.
- **Selections**: everything; chosen kinds (security with a minimum
  severity, kernel, bug fixes, enhancements) plus include/exclude patterns;
  or specific packages pinned to the version seen when they were picked.
  Each host's own "never install" list always applies. Every install rescans
  first.
- **Other updaters**: each scan checks whether `unattended-upgrades` (on by
  default on Ubuntu) or `dnf-automatic` installs updates by itself, since
  anything it installs during a FleetWright run would be recorded as
  FleetWright's. Such hosts are flagged on their page and under *Needs
  attention*, and *Turn off* stops them: on Ubuntu by writing
  `/etc/apt/apt.conf.d/99fleetwright-no-unattended-upgrades` (delete it to
  undo), on Fedora with `systemctl disable --now` on the timer (`enable --now`
  to undo). Agents older than 0.2.0 don't report this; reinstall them.

## Scheduling

- **Auto-install policies**: which kinds of update, which hosts (groups, tags,
  all; minus excluded tags), daily, weekly or monthly in a window, how many
  hosts at a time, when to stop, and whether to reboot. Each has an on/off
  switch and a preview of what it would install right now.
- **One-off installs**: tick hosts or updates and choose *Schedule…*, or use
  *Schedule an install*. Optional admin approval; if the window opens
  unapproved, it's missed rather than run.
- **Repeating windows**: on *Schedule an install*, choose *Repeating* to run
  daily, weekly or monthly (on the 1st). It is saved as an auto-install policy,
  installs by kind or everything (not picked versions), and needs no separate
  approval.

## Notifications

**Settings → Notifications** sends a message by email (SMTP), webhook or
[ntfy](https://ntfy.sh) when a run fails, stops early or misses its window, a
host stays unreachable (for 30 minutes by default) and when it's back, a booked
install needs approval, or a critical security update appears; optionally also
when a run finishes cleanly, or when a host has needed a reboot for several
days (7 by default, set on the same page; one message per host each time).

Each channel picks its events and has a *Send test* button. Messages that pile
up for a channel within a few seconds go out as one, so an outage across many
hosts is one message. A failed send is retried with a growing delay for about
four hours, and the channel shows the error.

Webhooks get a JSON POST whose `text` field also makes it a Slack or Mattermost
message; with a signing secret, each carries `X-FleetWright-Signature:
sha256=<HMAC-SHA256 of the body>`. ntfy messages about problems are high
priority. Passwords, secrets and tokens are stored encrypted. Links in messages
use `FLEETWRIGHT_PUBLIC_URL`.

## Compliance report

**Reports** lists every host as patched, due, held, overdue or unknown, with the last
time FleetWright changed a package on it. Export it as CSV, or use **Export PDF** (your
browser's "Save as PDF"). A host is overdue when a security update that isn't held has
waited longer than the chosen 7, 14, 30 or 90 days, and unknown when it hasn't been
scanned successfully in the last two scan rounds (at least a day). Also `fw compliance`
and `GET /api/v1/compliance`.

## Backups and the secret key

An opt-in `backup` service saves the database and the HTTPS certificate and
key once a day (and at its first start), encrypted with
[age](https://age-encryption.org) to public keys only, so whoever holds the
server can make backups but not read them. The certificate is in it because
agents trust exactly this server's key: a server restored without it would
mean enrolling every agent again.

1. On another machine: `age-keygen -o fleetwright-backup.key` (an SSH key
   works too). Keep it, with a copy of `FLEETWRIGHT_SECRET_KEY`, off the server.
2. In `.env`: `BACKUP_AGE_RECIPIENTS=age1…` (its public key; several,
   comma-separated), and optionally `BACKUP_AT` (03:30 UTC), `BACKUP_KEEP` (14)
   and `BACKUP_DIR` (`./backups`). Copy that directory off the host too.
3. `docker compose --profile backup up -d`. One now:
   `docker compose --profile backup run --rm backup now`.

**Settings → Backups** shows the last backup, and the "backup" notification
event reports a failed backup or none for over a day. Backups older than
`BACKUP_MAX_AGE_DAYS` (90) are deleted; the newest is always kept, and
`BACKUP_MAX_GB` (0, off) caps the folder's size.

**Retention** (same page) sets how long finished runs and their logs are kept:
90 days by default (`FLEETWRIGHT_RUN_RETENTION_DAYS`), and an optional size limit
(`FLEETWRIGHT_RUN_MAX_MB`, off by default). Running or unfinished runs are never
removed, and the newest finished run is always kept. A value saved on the page
wins over the environment. To restore, on the new or
repaired server with the old `.env`:
`backup/restore.sh fleetwright-….tar.age fleetwright-backup.key`. It replaces
the database and the certificate, then starts FleetWright; agents reconnect by
themselves.

`FLEETWRIGHT_SECRET_KEY` encrypts stored SSH keys and notification secrets. To
change it, put the new key in `FLEETWRIGHT_SECRET_KEY`, the old one in
`FLEETWRIGHT_SECRET_KEY_PREVIOUS`, and restart: FleetWright re-encrypts
everything under the new key and says so in its log, after which the old key
can go from `.env` (everyone signs in again). Keep the old key with the
backups made before the change: restoring one of them needs it in
`FLEETWRIGHT_SECRET_KEY_PREVIOUS` again. If the key changes without the old
one, FleetWright says so to admins on every page rather than failing later on
each SSH connection.

## Container logs

Each service's container log is capped at 4 files of 50 MB (200 MB) per service
(`docker-compose.yml`, `json-file` driver).

The 30-day age limit is not enforced yet. The containers use the `json-file`
driver, which journald does not manage, so journald settings on the host do not
change how long these logs are kept. Changing the log driver is a separate
decision.

## Updating agents

Agents from 0.3.0 on update themselves when told to. A host whose agent isn't
the one this server hands out shows *Update to …* on its page, the hosts list
has an *Agent outdated* filter, and **Settings → Agents** has an *Update N
agents* button.

An update is a normal run: one host first, then a tenth of them at a time,
stopping at the first failure.

Each agent fetches its two files over its own verified HTTPS connection, checks
each against the SHA-256 the server sent over the WebSocket, refuses any other
file name and an agent that doesn't compile, saves the current files as
`*.prev`, swaps them in and exits for the wrapper to start the new one.

The wrapper is a small shell script installed outside the updatable bundle, and
systemd starts it instead of Python directly. It empties
`/run/fleetwright-agent/connected` on each start; the agent writes to it after
its WebSocket session is really up. If that hasn't happened within 300 seconds
(or the agent exits repeatedly), the wrapper restores the `*.prev` files and
restarts the old agent.

The server then sees the old version say hello and fails the task with *rolled
back*, so the canary/failure limit still protects the rest of the fleet. The
timeout can be changed with a `FLEETWRIGHT_AGENT_CONNECT_TIMEOUT` systemd
drop-in. The task also fails if no agent connects within
`FLEETWRIGHT_REBOOT_WAIT`.

The wrapper and service file are not part of a self-update, so an agent
installed before this change needs the install command from **Settings →
Agents** run on it once (a reinstall also fetches the new service file).
Agents older than 0.3.0 can't update themselves at all: run the install
command on them once. Agents installed from PyPI update themselves the same
way, inside their own `site-packages`; see [agent/README.md](agent/README.md).

## API

Everything the pages can do is also at `/api/v1` as JSON, with the same roles.
Make a token on your **Account** page (click your name), then:

```bash
curl -H "Authorization: Bearer fwt_…" https://fleetwright:8443/api/v1/hosts?status=security
```

Runs return their id at once and can be followed live with Server-Sent
Events, and retries are safe with an `Idempotency-Key`. Reference, examples and
every endpoint with its role: [docs/api.md](docs/api.md), and
`/api/v1/docs` on your own server.

**`fw`**, the command-line client, wraps it: `pipx install fleetwright-cli`
(once published; or `pipx install ./cli` from a checkout), then
`fw login --url https://fleetwright:8443` and, for example,
`fw run apply --group web --kinds security --batch 10% --canary --yes --wait`.
JSON output, stable exit codes and `--dry-run` make it safe to script, or to hand
to an AI agent with a viewer token. `fw mcp` also gives AI assistants typed
tools over MCP, with the token's role as the boundary and a dry run before any
run can start. See [cli/README.md](cli/README.md).

## Agentless hosts

FleetWright connects as the key's user and runs a root-owned copy of
`pkgops.py` installed on the host through sudo. The key can't run arbitrary
Python: sudo is limited to that one file, and no script is sent over SSH.

Put the public key from **Settings → SSH keys** in the user's
`~/.ssh/authorized_keys`, then copy the install command shown there and run it
on the host as root:

```bash
useradd -m -s /bin/bash fleetwright
install -d -m 700 -o fleetwright -g fleetwright ~fleetwright/.ssh
echo 'ssh-ed25519 AAAA… fleetwright-prod' >> ~fleetwright/.ssh/authorized_keys
chown fleetwright: ~fleetwright/.ssh/authorized_keys
curl -fsSL -k --pinnedpubkey 'sha256//…' https://fleetwright:8443/agentless/install.sh \
  | sudo sh -s -- fleetwright
```

The installer verifies the download's SHA-256, puts the copy at
`/opt/fleetwright-agentless/pkgops.py` (root-owned), writes a sudoers rule for
that path only, and removes the old rule for `python3`. The checksum comes from
the same server, so it catches a broken download, not a compromised server; the
pinned TLS key is what ties both to your FleetWright. It's safe to re-run:
after upgrading FleetWright, run it again on each host to refresh the copy.

**Upgrading from an earlier release breaks existing agentless hosts until the
installer is re-run on each one**: the server no longer sends pkgops over SSH,
and hosts with only the old `python3` rule fail. Upgrade the server, then
re-run the installer on every agentless host.
Paths, the exact sudoers rules and upgrade order are in
[docs/agentless.md](docs/agentless.md).

The key can still install packages and reboot through pkgops, so treat it as a
powerful key. Agent-based hosts are unaffected: their agent imports its own
copy of `pkgops.py` and uses no sudo.

## Security

- **HTTPS by default**, self-signed on first start (naming the host in
  `FLEETWRIGHT_PUBLIC_URL` and `FLEETWRIGHT_TLS_NAMES`). **Settings → HTTPS**
  shows the fingerprint, takes your own certificate and key (checked first; the
  old pair comes back if the new one won't load) or makes a new self-signed
  one.

  `FLEETWRIGHT_TLS=off` serves plain HTTP for a TLS proxy; set
  `FLEETWRIGHT_TRUSTED_PROXIES` to that proxy's address so its
  `X-Forwarded-For` is believed. No one else's is (with HTTPS on, no one's by
  default), so a client can't pick its own address to dodge the sign-in
  throttle.

  With `FLEETWRIGHT_TLS=off` the default is `127.0.0.1`, so a proxy on the same
  host works as is. In the bundled compose setup, a proxy on the Docker host
  usually connects from the bridge gateway instead. Find that address with
  `docker network inspect <project>_default` (the `Gateway` under `IPAM`, for
  example `172.18.0.1`) and set `FLEETWRIGHT_TRUSTED_PROXIES` to it. Until you
  do, the startup log warns that forwarded addresses are being ignored.

  Sign-in failures are also limited per account across all addresses (20 in 15 minutes).

  **Sole-admin recovery:** when the only admin is locked out, clear the lockout
  from the host, where the web app runs: `docker compose exec web python -m fleetwright.unlock admin@example.com` (without compose, run
  `python -m fleetwright.unlock admin@example.com` with the web app's environment). It
  forgets the failed sign-ins for that email from every address and changes no
  limit or password. A lost password still needs a setup link from another
  admin.

  Session cookies are HTTPS-only whenever TLS is on.
- **Agents verify the server during the TLS handshake**, before sending their
  token. The install command pins the server's public key
  (`curl --pinnedpubkey`), and the agent trusts the exact certificate it
  enrolled with, plus the system CAs. When the certificate changes, connected
  agents are sent the new one over their existing connection first. **Settings → HTTPS**
  lists agents whose recorded pin is old or unknown and gives the re-enrol command
  (agents acknowledge the new pin, and a successful reconnect records it too). Agents
  refuse plain `http://`/`ws://` unless enrolled with `--insecure`.
- **SSH host keys are pinned** on first contact. After that only the pinned
  key is accepted in the handshake, so a host offering a different key is
  refused before FleetWright authenticates or sends anything. To skip that
  first-use trust, paste `ssh-keyscan` output when adding a host (or on its
  page): every pasted `ssh-ed25519`/`ssh-rsa` key is then checked on every
  connection. *Forget host keys* clears both kinds after a deliberate rebuild.
  Like it, replacing or clearing recorded keys, or changing the address or port
  of a host that has them, needs an admin; operators can still record keys for a
  host that has none.
- **Secrets**: SSH private keys, notification secrets and the HTTPS private key
  are encrypted (Fernet, or a key-encrypted PEM for HTTPS, both from
  `FLEETWRIGHT_SECRET_KEY`).

  New HTTPS keys are encrypted before they are written; an older plaintext key
  (including a `key.pem.prev` left by an upgrade) is encrypted on the next
  start, and a key from before a secret change is re-encrypted from
  `FLEETWRIGHT_SECRET_KEY_PREVIOUS`. Backup copies kept outside the app may
  still be plain.

  Because the password comes from `FLEETWRIGHT_SECRET_KEY`, keep a copy of that
  secret with the volume backup but store it separately from the volume: with
  both together, encryption only protects against casual reading. Losing the
  secret loses the HTTPS key, and a replacement certificate must be re-enrolled
  on every agent. If none of the known keys opens it, HTTPS won't start and no
  new certificate is made (agents trust this one).

  Agent tokens, enrolment tokens, API tokens and setup links are stored only as
  SHA-256 hashes; passwords use Argon2.
- **Accounts**: no default password. The first admin needs the setup code
  from the log; others get single-use setup links. Roles: admin, operator,
  viewer, checked in one place for the pages and the API alike. Every change
  is in the audit log.
- **Sessions** last 14 days. Signing out ends all of that person's sessions on
  every browser, and so do a new setup link (a reset) and setting a password
  from one. API tokens are separate: revoke those on their own.
- **API tokens** act with their person's role or a lower one, can expire and
  be revoked, and are rate-limited. The API accepts only tokens, never the
  session cookie, so other sites can't use a signed-in browser.
- **Data at rest, what FleetWright does and what the disk must do.** FleetWright
  encrypts the secrets listed above and the HTTPS key, and backups are
  encrypted with age. It does **not** encrypt the database files (hosts, package
  history, audit log) or the certificate's public half on the volumes. Put the
  Docker volumes `fleetwright_pgdata` and `fleetwright_certs` (or what
  `PGDATA_VOLUME` and `CERTS_VOLUME` name) on an encrypted disk: LUKS on the
  host, or the cloud provider's encrypted volumes. Check the device under the
  volume's storage path with `findmnt -no SOURCE <mount>` and then
  `lsblk -s <device>`: a `crypt` device should sit above the disk. A volume on
  an unencrypted disk is the gap this doesn't close.
- Not yet: the Postgres connection inside the compose network is
  unencrypted. A database on another host can use verified TLS through
  `FLEETWRIGHT_DB_SSLMODE` and `FLEETWRIGHT_DB_SSLROOTCERT` (below).

## Configuration

See `.env.example`. The worker also takes `FLEETWRIGHT_SSH_CONCURRENCY` (50),
`FLEETWRIGHT_SCAN_INTERVAL_MIN` (360), `FLEETWRIGHT_TASK_TIMEOUT` (3600 s) and
`FLEETWRIGHT_REBOOT_WAIT` (600 s).

Before installing, a host checks its free disk space and fails with the reason
rather than stopping part way: 2048 MB on `/` and `/var`, 200 MB on `/boot`
(the last two when they are their own filesystem). Change them with
`FLEETWRIGHT_MIN_FREE_ROOT_MB`, `_VAR_MB` and `_BOOT_MB`; 0 turns a check off.
A held package manager lock is noted in the run log. Agents need updating, and
agentless hosts the installer run again, before they check.

**Apply security** and **Apply all** (on the Hosts page and a host's page) run the
same two checks first and show the answers. A host short of space is skipped, a
held lock is only a warning, and a host that couldn't be checked is left out
unless you tick it. Schedules, the API and **Apply ticked now** start directly.

### Remote Postgres over TLS

The bundled `db` service is on the private compose network. If Postgres is on
another host, set its address in `.env` (the compose files set
`POSTGRES_HOST=db` for the app, so use `DATABASE_URL`) and require a verified
TLS connection:

```ini
DATABASE_URL=postgresql://fleetwright:change-me@db.example.com:5432/fleetwright
FLEETWRIGHT_DB_SSLMODE=verify-full
FLEETWRIGHT_DB_SSLROOTCERT=/etc/fleetwright/db-ca.pem
```

`FLEETWRIGHT_DB_SSLMODE` accepts libpq's `disable`, `allow`, `prefer`,
`require`, `verify-ca` and `verify-full`; only the last two check the CA, and
only `verify-full` checks the server name in the certificate. Both settings
are optional: with neither set, the URL is left as written, so local installs
are unchanged. A `DATABASE_URL` you supply takes precedence over `POSTGRES_*`;
the TLS settings are appended to it, overriding `sslmode`/`sslrootcert`
already in its query string. The web pool and both LISTEN connections (gateway
and worker) all use that one URL.

Mount the CA at the path given to `FLEETWRIGHT_DB_SSLROOTCERT` in every
container that connects. Put `db-ca.pem` next to `docker-compose.yml` and add
`docker-compose.override.yml` (compose picks it up automatically; with
podman-compose, pass `-f docker-compose.yml -f docker-compose.override.yml`):

```yaml
services:
  web:
    volumes:
      - ./db-ca.pem:/etc/fleetwright/db-ca.pem:ro,z
  worker:
    volumes:
      - ./db-ca.pem:/etc/fleetwright/db-ca.pem:ro,z
```

`:z` is for SELinux with podman; omit it with Docker. Restart with
`docker compose up -d`. The bundled `db` service and its volume are then
unused and can be left running. The optional `backup` service uses `pg_dump`
with its own `PG*` variables, so a remote database needs separate backup
configuration.

### Encrypted volumes

FleetWright doesn't encrypt its own files. The database (Postgres data) and the
certificate volume (the HTTPS key, which is also encrypted with
`FLEETWRIGHT_SECRET_KEY`) are plain files on the host unless the disk under them
is encrypted. To keep them on an encrypted disk, such as a LUKS volume or an
encrypted cloud disk:

1. Create the directories on the encrypted mount, with the owners the containers
   run as. Bind mounts don't take ownership from the image, so set it yourself:

   ```bash
   sudo mkdir -p /srv/fleetwright/pgdata /srv/fleetwright/certs
   sudo chown 70:70 /srv/fleetwright/pgdata      # postgres:16-alpine runs as uid 70
   sudo chmod 700 /srv/fleetwright/pgdata
   sudo chown 10001:10001 /srv/fleetwright/certs # FleetWright runs as uid 10001
   sudo chmod 700 /srv/fleetwright/certs
   ```

2. Set the absolute paths in `.env`:

   ```ini
   PGDATA_DIR=/srv/fleetwright/pgdata
   CERTS_DIR=/srv/fleetwright/certs
   ```

   Unset, both use named volumes (`fleetwright_pgdata`, `fleetwright_certs`), as
   before. Use an absolute path: a relative one such as `pgdata` would name a
   new volume instead. Move an existing database with a backup and restore (or
   copy the volume's contents) before you change the setting, since an empty
   directory starts a new database.

3. Check the disk:

   ```bash
   scripts/check-encrypted-storage.sh /srv/fleetwright/pgdata /srv/fleetwright/certs
   ```

   It exits 0 only when each directory is on a `dm-crypt` (LUKS) device. For a
   named volume, pass its mountpoint from `docker volume inspect -f
   '{{.Mountpoint}}' fleetwright_pgdata` (or `podman volume inspect`).

The check looks at the device under each directory. It can't see encryption that
a cloud provider applies to its disks; it will report those as not on dm-crypt.
Confirm that in the provider's settings. The check is not run at start-up, so a
plain disk still starts; it's a check you run, not a gate.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

`requirements.txt` has the version ranges; the image installs `requirements.lock`,
the exact versions resolved from them inside the image's base and checked with
`pip-audit -r requirements.lock --no-deps --disable-pip`. Its header says how to
refresh it. The server needs nothing from PyPI. The agent and `fw` are packaged
for separate publication as `fleetwright-agent` and `fleetwright-cli`, each with its own
`pyproject.toml`; [docs/release.md](docs/release.md) has the release procedure.

The Postgres schema is versioned SQL in `fleetwright/migrations/`, applied by
[yoyo-migrations](https://ollycope.com/software/yoyo/latest/) when the web or
worker starts, under the advisory lock the old `schema.sql` path used. Fresh
installs and upgrades use the same migrations; the initial one is safe to
replay on databases made by earlier versions. Never edit an applied migration:
add a new numbered file. See [docs/migrations.md](docs/migrations.md).

`tests/integration/run.sh` (Docker or podman, in a scratch copy) builds and starts
the whole stack, runs the API smoke test against SSH hosts, installs the agent into
Ubuntu 24.04 and Fedora 44 systemd containers with the real install command, scans
them with real apt and dnf, drives them with `fw`, and loads every page.
[CI](.github/workflows/ci.yml) runs it on every push, with the unit tests,
`pip-audit` of `requirements.lock` (also weekly) and `gitleaks` over the whole history.

Tested against Ubuntu 24.04 and Fedora 44 cloud images.

`tests/distro/run.sh` (podman or docker, not in CI) runs the same `pkgops.py` read-only
(`facts` and `scan`) inside Debian 12, Rocky 9 and 10, Alma 9 and 10, Red Hat UBI 9 and
Fedora. All pass. Debian uses apt; the rest use dnf, and Rocky and Alma 9 and 10 are on
dnf4 (`dnf advisory` does not exist there, so security data comes from `dnf updateinfo`).
Limits:
- UBI 9 and the Fedora image had no pending updates, so they check that the scan runs,
  not the update logic. UBI also has no full BaseOS repos. Actual RHEL needs a subscription
  and wasn't tested.
- On Rocky and Alma, reboot detection needs `dnf-utils` (`needs-restarting`), and the
  OS-hold list needs the `versionlock` plugin. Without them, reboot shows as not needed
  and holds show as none.
- Installing the agent (systemd, sudoers) was not tested on the RHEL family.

### Browser tests

The notification pages and the compliance report have browser tests (Playwright, Chromium) that run the
real pages against sample data with an in-memory store, so no Postgres is needed:

```sh
pip install -r requirements.lock pytest playwright
python -m playwright install chromium
python -m pytest -q tests/browser
```

They run in CI as the `browser` job in `.github/workflows/ci.yml`.

## Licence

MIT: see [LICENSE](LICENSE). FleetWright is fully open source.
