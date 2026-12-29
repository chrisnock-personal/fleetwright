#!/usr/bin/env python3
"""
FleetWright agent.

Runs as root under systemd, keeps one WebSocket open to the FleetWright
server (it dials out; the host needs no open port), scans for updates on
its own timer and runs the operations the server sends. It runs only
pkgops operations (scan, apply, reboot, auto_off), never arbitrary commands,
and can replace its own two files with the server's (agent_update): each is
fetched over the same verified HTTPS and must match the SHA-256 the server
sent over the WebSocket. The old files are kept as .prev for the wrapper to
restore if this version never connects.

    fleetwright-agent enroll <server url> <enrolment token> [--ca server.pem] [--insecure]
    fleetwright-agent run
    fleetwright-agent scan             # one scan, printed, for checking

The same commands run as `python3 fleetwright_agent.py …` from a checkout, and
as `fleetwright-agent …` when installed from PyPI (`pip install fleetwright-agent`).
Needs python3 and websockets (packaged as python3-websockets on Ubuntu and Fedora,
or installed with the package).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import random
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pkgops  # noqa: E402

AGENT_VERSION = "0.4.6"
AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
# The files a self-update may replace; the server can't name any other path.
# The '.prev' copies and the wrapper are deliberately not in this set: they're
# the rollback path, not the version the server checks.
BUNDLE_FILES = ("fleetwright_agent.py", "pkgops.py")
CONFIG_PATH = os.environ.get("FLEETWRIGHT_AGENT_CONFIG", "/etc/fleetwright-agent/agent.json")
# /run rather than /tmp: the service has PrivateTmp=true, and the wrapper must
# see the marker this process writes on a different side of that boundary.
CONNECTED_MARKER = (os.environ.get("FLEETWRIGHT_AGENT_CONNECTED_MARKER")
                    or os.environ.get("FLEETWRIGHT_AGENT_MARKER")
                    or os.environ.get("AGENT_CONNECTED_MARKER")
                    or "/run/fleetwright-agent/connected")
log = logging.getLogger("fleetwright-agent")


def load_config() -> dict:
    with open(CONFIG_PATH) as f:
        return json.load(f)


def save_config(cfg: dict) -> None:
    os.makedirs(os.path.dirname(CONFIG_PATH), mode=0o700, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    os.replace(tmp, CONFIG_PATH)


def tls_context(cfg: dict) -> ssl.SSLContext:
    """The system CAs plus the FleetWright certificates this agent was given."""
    ctx = ssl.create_default_context()
    for pem in cfg.get("trust") or []:
        ctx.load_verify_locations(cadata=pem)
    return ctx


def enroll(server: str, token: str, ca_file: str | None = None, insecure: bool = False) -> int:
    server = server.rstrip("/")
    if server.startswith("http://") and not insecure:
        print("Refusing to enrol over plain HTTP (the token and tasks would be readable and "
              "changeable on the network). Use https, or pass --insecure.", file=sys.stderr)
        return 1
    trust = []
    if ca_file:
        with open(ca_file) as f:
            trust.append(f.read())
    cfg = {"server": server, "trust": trust, "insecure": insecure}
    request = {"token": token, "facts": host_facts(server)}
    proof = existing_agent_token(server)
    if proof:
        # A reinstall: the server re-keys this host only for its current agent token.
        request["agent_token"] = proof
    body = json.dumps(request).encode()
    req = urllib.request.Request(f"{server}/api/agent/enroll", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        ctx = tls_context(cfg) if server.startswith("https://") else None
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as e:
        print(f"Enrolment refused: {e.code} {e.read().decode(errors='replace')}", file=sys.stderr)
        return 1
    except urllib.error.URLError as e:
        print(f"Can't reach {server}: {e.reason}", file=sys.stderr)
        return 1
    cfg.update(token=data["agent_token"], host_id=data["host_id"], name=data["name"])
    save_config(cfg)
    print(f"Enrolled as {data['name']} (host {data['host_id']})")
    return 0


def existing_agent_token(server: str) -> str:
    """The agent token this host already holds for this server, if it was enrolled
    before: the proof a reinstall needs to keep its host. Never sent to a different
    server."""
    try:
        cfg = load_config()
    except (OSError, ValueError):
        return ""
    if not isinstance(cfg, dict) or str(cfg.get("server") or "").rstrip("/") != server:
        return ""
    return str(cfg.get("token") or "")


def host_facts(server: str) -> dict:
    """pkgops facts plus the address this host uses to reach the server."""
    facts = pkgops.facts()
    try:
        import socket
        from urllib.parse import urlsplit
        u = urlsplit(server)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((u.hostname, u.port or 443))   # UDP: picks a route, sends nothing
            facts["address"] = s.getsockname()[0]
    except OSError:
        pass
    return facts


def bundle_id(hashes: dict[str, str]) -> str:
    """One short id for a set of agent files (the server computes the same)."""
    joined = "".join(f"{name}:{hashes[name]}\n" for name in sorted(hashes))
    return hashlib.sha256(joined.encode()).hexdigest()[:16]


def own_bundle() -> str:
    hashes = {}
    for name in BUNDLE_FILES:
        with open(os.path.join(AGENT_DIR, name), "rb") as f:
            hashes[name] = hashlib.sha256(f.read()).hexdigest()
    return bundle_id(hashes)


def atomic_write(path: str, data: bytes, mode: int = 0o644) -> None:
    """Replace path with data via a file in the same directory: no reader ever
    sees a half-written file, including the wrapper restoring a rolled-back agent."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def mark_connected(path: str | None = None) -> None:
    """Tell the wrapper this agent got all the way to a connected session.

    A marker left over from a previous start would be wrong, so the wrapper
    empties it before each attempt. Failing to write it must not break the
    connection: rollback is best-effort too.
    """
    target = (path or os.environ.get("FLEETWRIGHT_AGENT_CONNECTED_MARKER")
              or os.environ.get("FLEETWRIGHT_AGENT_MARKER")
              or os.environ.get("AGENT_CONNECTED_MARKER") or CONNECTED_MARKER)
    try:
        os.makedirs(os.path.dirname(target) or ".", mode=0o755, exist_ok=True)
        atomic_write(target, f"{time.time():.0f}\n".encode(), 0o644)
    except OSError as e:
        log.warning("couldn't write the connected marker %s: %s", target, e)


# Older/newer callers may use either name; both refer to the same helper.
touch_connected_marker = mark_connected


def self_update(cfg: dict, want: dict, log) -> dict:
    """Fetch the server's agent files, check each against its SHA-256, keep the
    current files as '.prev', then swap them in together. The caller exits
    afterwards, and the wrapper starts and watches the new agent."""
    files = want.get("files") or {}
    if set(files) != set(BUNDLE_FILES) or not all(re.fullmatch(r"[0-9a-f]{64}", h) for h in files.values()):
        raise pkgops.OpError("the server sent an unexpected file list")
    if want.get("bundle") == own_bundle():
        log("already this version")
        return {"ok": True, "restarting": False}
    ctx = tls_context(cfg) if cfg["server"].startswith("https://") else None
    staged = []
    try:
        for name in BUNDLE_FILES:
            log(f"fetching {name}")
            with urllib.request.urlopen(f"{cfg['server']}/agent/files/{name}", timeout=60, context=ctx) as r:
                data = r.read()
            got = hashlib.sha256(data).hexdigest()
            if got != files[name]:
                raise pkgops.OpError(f"{name}: SHA-256 {got[:12]}… doesn't match the {files[name][:12]}… "
                                     "the server announced; nothing replaced")
            tmp = os.path.join(AGENT_DIR, name + ".new")
            with open(tmp, "wb") as f:
                f.write(data)
            os.chmod(tmp, 0o644)
            staged.append((tmp, os.path.join(AGENT_DIR, name)))
        with open(staged[0][0]) as f:
            compile(f.read(), "fleetwright_agent.py", "exec")  # refuse an agent that can't even start
        # Only now, with every hash checked and the new agent compilable, keep
        # a way back. All copies are written before any final file is replaced,
        # so the wrapper can never find a half-saved backup.
        for _, final in staged:
            with open(final, "rb") as f:
                atomic_write(final + ".prev", f.read())
        for tmp, final in staged:
            os.replace(tmp, final)
    finally:
        for tmp, _ in staged:
            if os.path.exists(tmp):
                os.remove(tmp)
    log(f"replaced; restarting as {want.get('version', '?')}")
    return {"ok": True, "restarting": True, "version": want.get("version"), "bundle": want.get("bundle")}


def ws_url(server: str) -> str:
    if server.startswith("https://"):
        return "wss://" + server[len("https://"):] + "/api/agent/ws"
    return "ws://" + server[len("http://"):] + "/api/agent/ws"


async def ws_connect(cfg: dict):
    import websockets
    url = ws_url(cfg["server"])
    if url.startswith("ws://") and not cfg.get("insecure"):
        raise RuntimeError("refusing a plain ws:// connection; enrol over https, or with --insecure")
    headers = {"Authorization": f"Bearer {cfg['token']}"}
    # The server's certificate is checked during the TLS handshake, before the token is sent.
    opts = dict(max_size=2**24, ping_interval=30, ping_timeout=60,
                ssl=tls_context(cfg) if url.startswith("wss://") else None)
    major = int(websockets.__version__.split(".")[0])
    if major >= 14:
        return await websockets.connect(url, additional_headers=headers, **opts)
    return await websockets.connect(url, extra_headers=headers, **opts)


class Agent:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.ws = None
        self.busy = asyncio.Lock()
        self.scan_interval = 360 * 60
        self.manage_snaps = False
        self.last_scan: float | None = None  # None: never scanned
        self.loop: asyncio.AbstractEventLoop | None = None

    async def send(self, msg: dict) -> None:
        if self.ws is not None:
            await self.ws.send(json.dumps(msg))

    def _logger(self, task_id):
        """A pkgops log callback (called from a worker thread) that ships lines to the server."""
        buf: list[str] = []
        state = {"last": time.monotonic()}

        def flush():
            if buf:
                text = "".join(buf)
                buf.clear()
                asyncio.run_coroutine_threadsafe(
                    self.send({"type": "log", "task_id": task_id, "text": text}), self.loop)
            state["last"] = time.monotonic()

        def line(text: str):
            buf.append(f"{time.strftime('%H:%M:%S', time.gmtime())} {text}\n")
            if time.monotonic() - state["last"] > 1.0 or len(buf) > 200:
                flush()

        line.flush = flush
        return line

    async def run_op(self, task_id, op: str, args: dict) -> None:
        async with self.busy:
            logger = self._logger(task_id)

            def work():
                try:
                    if op == "scan":
                        # The server also tells us its current setting: its own scheduled
                        # scans must not re-hold snaps after an admin turns management off.
                        if "manage_snaps" in args:
                            self.manage_snaps = bool(args["manage_snaps"])
                        return pkgops.op_scan(logger,
                                              manage_snaps=bool(args.get("manage_snaps")),
                                              release_snaps=bool(args.get("release_snaps")),
                                              adopt_legacy_hold=bool(args.get("adopt_legacy_hold")),
                                              release_unowned_hold=bool(args.get("release_unowned_hold")))
                    if op == "apply":
                        sel = args.get("selection") or {"mode": "all"}
                        if not isinstance(sel, dict):
                            raise pkgops.OpError("bad selection")
                        return pkgops.op_apply(sel, logger)
                    if op == "preflight":
                        return pkgops.op_preflight(args.get("min_free_mb"), logger)
                    if op == "service_check":
                        return pkgops.op_service(args.get("name"), logger)
                    if op == "auto_off":
                        return pkgops.op_auto_off(logger)
                    if op == "agent_update":
                        return self_update(self.cfg, args, logger)
                    return {"ok": False, "error": f"operation {op} isn't allowed"}
                except pkgops.OpError as e:
                    return {"ok": False, "error": str(e)}
                except Exception as e:  # noqa: BLE001
                    return {"ok": False, "error": f"{type(e).__name__}: {e}"}
                finally:
                    logger.flush()

            result = await asyncio.to_thread(work)
            if op in ("scan", "apply", "auto_off"):
                self.last_scan = time.monotonic()
            await self.send({"type": "result", "task_id": task_id, "result": result})
            if op == "agent_update" and result.get("restarting"):
                log.info("updated to %s; exiting so systemd starts the new agent", result.get("version"))
                await asyncio.sleep(1)
                os._exit(0)

    async def reboot(self, task_id) -> None:
        async with self.busy:
            log.info("rebooting at the server's request (task %s)", task_id)
            await asyncio.to_thread(pkgops.op_reboot, lambda _l: None)

    async def scheduled_scans(self) -> None:
        await asyncio.sleep(random.uniform(5, 60))  # spread a fleet's first scans out
        while True:
            due = 0.0 if self.last_scan is None else \
                self.last_scan + self.scan_interval * random.uniform(0.9, 1.1)
            if time.monotonic() >= due and not self.busy.locked():
                async with self.busy:
                    result = await asyncio.to_thread(self._quiet_scan)
                    self.last_scan = time.monotonic()
                try:
                    await self.send({"type": "inventory", "result": result})
                except Exception:  # noqa: BLE001 - sent again next time
                    self.last_scan = None
            await asyncio.sleep(30)

    def _quiet_scan(self) -> dict:
        try:
            return pkgops.op_scan(lambda _l: None, manage_snaps=self.manage_snaps)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    async def add_trust(self, pem: str, pin: str = "") -> None:
        """Remember a certificate the server sent over the already-verified connection,
        so the agent still connects after the server's certificate is replaced. Acknowledge
        the pin so the dashboard knows this agent can reconnect with it."""
        if "BEGIN CERTIFICATE" not in pem:
            log.warning("ignored an unreadable certificate from the server")
            return
        if pem in (self.cfg.get("trust") or []):
            if pin:
                await self.send({"type": "trust_ack", "pin": pin})   # already trusted
            return
        try:
            ssl.create_default_context().load_verify_locations(cadata=pem)
        except (ssl.SSLError, ValueError):
            log.warning("ignored an unreadable certificate from the server")
            return
        self.cfg["trust"] = ((self.cfg.get("trust") or []) + [pem])[-4:]
        save_config(self.cfg)
        log.info("now also trusting a new server certificate")
        if pin:
            await self.send({"type": "trust_ack", "pin": pin})

    async def session(self) -> None:
        self.ws = await ws_connect(self.cfg)
        log.info("connected to %s", self.cfg["server"])
        await self.send({"type": "hello", "version": AGENT_VERSION, "bundle": own_bundle(),
                         "facts": host_facts(self.cfg["server"])})
        # Only a successful session counts: a failed first dial leaves the
        # wrapper waiting, so it can restore the files if this agent won't start.
        mark_connected()
        pending: set = set()
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                kind = msg.get("type")
                if kind == "welcome":
                    self.scan_interval = int(msg.get("scan_interval_min", 360)) * 60
                    self.manage_snaps = bool(msg.get("manage_snaps"))
                elif kind == "task":
                    t = asyncio.create_task(self.run_op(msg.get("task_id"), str(msg.get("op")),
                                                        msg.get("args") or {}))
                    pending.add(t)
                    t.add_done_callback(pending.discard)
                elif kind == "reboot":
                    t = asyncio.create_task(self.reboot(msg.get("task_id")))
                    pending.add(t)
                    t.add_done_callback(pending.discard)
                elif kind == "ping":
                    await self.send({"type": "pong"})
                elif kind == "trust":
                    await self.add_trust(str(msg.get("pem") or ""), str(msg.get("pin") or ""))
        finally:
            self.ws = None

    async def main(self) -> None:
        self.loop = asyncio.get_running_loop()
        asyncio.create_task(self.scheduled_scans())
        backoff = 2
        while True:
            started = time.monotonic()
            try:
                await self.session()
            except Exception as e:  # noqa: BLE001
                code = getattr(getattr(e, "rcvd", None), "code", None) or getattr(e, "code", None)
                if code == 4401:
                    log.error("the server refused this agent's token; enrol it again")
                else:
                    log.warning("connection lost: %s", e)
            if time.monotonic() - started > 60:
                backoff = 2
            await asyncio.sleep(backoff + random.uniform(0, backoff))
            backoff = min(backoff * 2, 300)


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if len(argv) >= 3 and argv[0] == "enroll":
        rest = argv[3:]
        ca = rest[rest.index("--ca") + 1] if "--ca" in rest and rest.index("--ca") + 1 < len(rest) else None
        return enroll(argv[1], argv[2], ca_file=ca, insecure="--insecure" in rest)
    if argv[:1] == ["scan"]:
        print(json.dumps(pkgops.op_scan(), indent=1))
        return 0
    if argv[:1] == ["run"]:
        if os.geteuid() != 0:
            print("The agent runs as root.", file=sys.stderr)
            return 1
        agent = Agent(load_config())
        asyncio.run(agent.main())
        return 0
    print(__doc__)
    return 2


def cli() -> int:
    """The ``fleetwright-agent`` console script: main() with the command line's argv."""
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
