# fleetwright-agent

The FleetWright agent. It runs on each host as root under systemd, keeps one
outbound WebSocket open to a FleetWright server (so the host needs no open
port), scans for package updates on the server's timer, and runs only the
operations the server sends: scan, apply, reboot, turn off a distribution's
own automatic updater, and update itself. It never runs arbitrary commands.

The distribution is named `fleetwright-agent` on PyPI. It installs one command:

```bash
fleetwright-agent scan             # one scan, printed
fleetwright-agent enroll https://fleetwright:8443 <enrolment token>
fleetwright-agent run              # the service: connect and stay connected
```

`enroll` and `run` need root (they write `/etc/fleetwright-agent/agent.json`,
default overridable with `FLEETWRIGHT_AGENT_CONFIG`); `scan` needs root to
refresh the package lists. Python 3.10 or newer; the only dependency is
`websockets`.

## The normal way: the server's installer

You usually don't install the agent by hand. **Settings → Agents** in
FleetWright gives one command that installs it into `/opt/fleetwright-agent`,
enrols it and starts the systemd service. That path stays the recommended one
for managed fleets: it pins the server's certificate, installs
`python3-websockets` from the distribution and needs no Python packaging tools
on the host.

This PyPI package is the same two files (`fleetwright_agent.py` and
`pkgops.py`) for hosts where pip is the better fit: pip-managed machines,
containers, images and automation.

## Installing from PyPI instead

Run the agent from its own virtual environment, so the host's Python stays
untouched:

```bash
sudo python3 -m venv /opt/fleetwright-agent-venv
sudo /opt/fleetwright-agent-venv/bin/pip install fleetwright-agent
sudo /opt/fleetwright-agent-venv/bin/fleetwright-agent enroll https://fleetwright:8443 <token>
```

When FleetWright serves its own self-signed certificate, fetch it first and
pass it to `enroll`, so the agent trusts exactly that certificate (and the
system CAs):

```bash
sudo install -d -m 700 /etc/fleetwright-agent
sudo curl -fsSLk https://fleetwright:8443/agent/server.pem -o /etc/fleetwright-agent/server.pem
sudo /opt/fleetwright-agent-venv/bin/fleetwright-agent enroll https://fleetwright:8443 <token> \
    --ca /etc/fleetwright-agent/server.pem
```

Then a unit like the one the installer writes, with the venv's command:

```ini
[Unit]
Description=FleetWright agent (package updates)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/opt/fleetwright-agent-venv/bin/fleetwright-agent run
Restart=always
RestartSec=10
PrivateTmp=true
ProtectHome=read-only

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now fleetwright-agent
```

## Self-updates and pip

Agents from 0.3.0 update themselves when the server tells them to: they fetch
their two files over their own verified HTTPS connection, check each against
the SHA-256 the server sent, and swap them in. A pip-installed agent does the
same, inside its own `site-packages`, so it stays as current as the fleet; pip's
recorded version then lags behind the files. `pip install --upgrade
fleetwright-agent` still works and puts that version's files back (restart the
service afterwards).

## Development

The agent's source of truth is `agent/fleetwright_agent.py` in the FleetWright
repository, and `agent/pkgops.py` is a symlink to the server's
`fleetwright/pkgops.py`, which is what the server hands out and pipes over SSH.
Build the package from `agent/`:

```bash
python -m build
python -m pip install dist/fleetwright_agent-*.whl
```

## Licence

MIT: see the [FleetWright repository](https://github.com/chrisnock-personal/fleetwright).
