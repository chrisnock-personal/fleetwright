# Agentless hosts

FleetWright reaches an agentless host over SSH with a key stored under
**Settings → SSH keys**. The worker connects as that key's user and runs one
FleetWright operation at a time: `scan`, `apply`, `reboot`, `facts` or
`auto_off`.

The SSH user does **not** get to run `python3` as root.
The server serves a small installer that puts a root-owned copy of the same
`pkgops.py` the agent uses on the host, and sudo is limited to that one file.
No code is piped over SSH any more.

## Set up a host

1. Add or generate a key under **Settings → SSH keys**. Note the *Connects as*
   user (`fleetwright` by default).
2. Put that key's public key in the user's `~/.ssh/authorized_keys` on each
   host. If the user doesn't exist yet, the installer creates it:

   ```sh
   useradd -m -s /bin/bash fleetwright
   install -d -m 700 -o fleetwright -g fleetwright ~fleetwright/.ssh
   echo 'ssh-ed25519 AAAA… fleetwright-prod' >> ~fleetwright/.ssh/authorized_keys
   chown fleetwright: ~fleetwright/.ssh/authorized_keys
   ```

3. Copy the install command from **Settings → SSH keys** and run it as root on
   the host. It pins the server's public key when FleetWright serves HTTPS
   itself:

   ```sh
   curl -fsSL -k --pinnedpubkey 'sha256//…' https://fleetwright:8443/agentless/install.sh \
     | sudo sh -s -- fleetwright
   ```

   Change the last argument if the key connects as another user. Over plain
   HTTP (behind a TLS proxy, or for a test), add `--insecure` after it.

4. Add the host under **Hosts → Add SSH hosts**. The first connection pins its
   SSH host key; a different key later is refused before anything is sent.

## What the installer does

- Fetches `/agentless/pkgops.py` and checks its SHA-256 against the checksum
  embedded in the served installer. A bad download changes nothing. Both come
  from the same server, so this guards against corruption, not a compromised
  server; the pinned TLS key authenticates the server.
- Syntax-checks the file, then moves it atomically to
  `/opt/fleetwright-agentless/pkgops.py`, mode `0755`, owned by root, in a
  root-owned directory.
- Writes `/etc/sudoers.d/fleetwright` (mode `0440`) with only these rules for
  the SSH user, after checking them with `visudo -cf`:

  ```sudoers
  fleetwright ALL=(root) NOPASSWD: /opt/fleetwright-agentless/pkgops.py
  fleetwright ALL=(root) NOPASSWD: /opt/fleetwright-agentless/pkgops.py *
  ```

  The second rule allows the operation and its JSON argument; both are
  handled and validated inside pkgops. The first allows a bare invocation.
- Removes the old `fleetwright ALL=(root) NOPASSWD: /usr/bin/python3` rule for
  that user, while keeping any other rules in the file. If another broad
  Python rule is found, it prints a warning for an admin to review.
- Is idempotent: running it again refreshes the copy and leaves exactly the
  two rules above.

Connecting as `root` works too (no sudo rule is installed), but a dedicated
non-root user is safer. The SSH key can still install packages and reboot
through pkgops, so protect it as you would a root key — just not one that can
run arbitrary Python.

## Upgrades

The server always runs the copy on the host; it never sends its own source.
After upgrading FleetWright, re-run the install command on each agentless host
to install a newer pkgops when one shipped. A task whose host has an older
copy still runs, but its log says so. Upgrade the server **before** the hosts:
an older server pipes source to `sudo python3 -`, which the narrower rule no
longer permits.

The agent-based path is unchanged: agents keep importing their own copy of
`pkgops.py` from `/opt/fleetwright-agent` and need no sudo.
