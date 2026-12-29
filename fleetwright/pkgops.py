#!/usr/bin/env python3
"""
pkgops.py
~~~~~~~~~
Everything FleetWright does on a host, in one standard-library-only file.

The agent imports it. For agentless (SSH) hosts the server runs a root-owned
copy installed on the host through sudo, so both ways of reaching a host run
exactly the same code. That copy is never sent over SSH: sudo is limited to
the installed file, not to python3.

Run as a script it prints progress lines, then one final line:
    FWRESULT {"ok": true, ...}

Operations
    facts                  what the host is (OS, kernel, boot id, instance id)
    scan                   refresh the package lists and list pending updates
    apply  <selection>     install the updates a selection picks (JSON argument),
                           after checking free disk space
    reboot                 reboot in a few seconds, returning first
    auto_off               stop unattended-upgrades / dnf-automatic installing updates

Supported: Ubuntu (apt) and Fedora (dnf5). Also tested in containers
(tests/distro/run.sh): Debian 12 (apt), and RHEL 9 and 10 with Rocky and Alma
(dnf4). On dnf4 the security data comes from `dnf updateinfo`; reboot detection
needs dnf-utils (needs-restarting) and holds need the versionlock plugin.
"""

from __future__ import annotations

import fnmatch
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime
from typing import Any

VERSION = "0.3.10"
RESULT_PREFIX = "FWRESULT "
# An id for this installation, made after install time. A container image's
# /etc/machine-id can be copied from its template; this file normally isn't.
INSTANCE_ID_PATH = "/etc/fleetwright-agent/instance-id"

SEVERITY_ORDER = {"low": 1, "moderate": 2, "important": 3, "critical": 4}
KERNEL_PATTERNS = ("kernel", "kernel-core", "kernel-modules*", "kernel-uki-virt",
                   "linux-image-*", "linux-headers-*", "linux-modules-*", "linux-generic*",
                   "linux-virtual*", "linux-image", "linux-headers")
# Commands get their arguments as a list, never through a shell; these also stop a
# value that starts with "-" being read as an option.
PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
PKG_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+.~^:_-]*$")
SNAPD_SOCKET = "/run/snapd.socket"
SNAP_HOLD_MARKER = "/var/lib/fleetwright/snap-hold"
# Snap names are lowercase letters, digits and dashes; an instance key (foo_bar) may follow.
SNAP_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
SNAP_REVISION = re.compile(r"^[0-9]+$")
APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a",
           "APT_LISTCHANGES_FRONTEND": "none"}
APT_OPTS = ["-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold"]
# Ubuntu hides phased updates from `apt-get upgrade`. A second simulation that
# includes them says exactly what is being withheld; apt elsewhere ignores the
# option, so the two simulations match and nothing is reported.
APT_PHASED_OPT = ["-o", "APT::Get::Always-Include-Phased-Updates=true"]


# Free space an install needs, in MiB. /var and /boot are checked only when they are
# their own filesystem (otherwise "/" covers them). The server sends its own values.
MIN_FREE_MB = {"/": 2048, "/var": 2048, "/boot": 200}
PROC_LOCKS = "/proc/locks"
LOCK_FILES = {
    "apt": ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock",
            "/var/cache/apt/archives/lock"),
    "dnf": ("/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock"),
}


class OpError(Exception):
    pass


def _print_log(line: str) -> None:
    print(line, flush=True)


# ─── Running commands ───────────────────────────────────────────────────────

def run(cmd: list[str], log=None, *, env: dict | None = None, ok_codes=(0,),
        quiet: bool = False) -> tuple[int, str]:
    """Run a command, streaming its output to log unless quiet. Returns (rc, output)."""
    full_env = dict(os.environ, LC_ALL="C.UTF-8", **(env or {}))
    if log and not quiet:
        log("$ " + " ".join(cmd))
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, env=full_env, text=True, errors="replace")
    out = []
    for line in proc.stdout:
        line = line.rstrip("\n")
        out.append(line)
        if log and not quiet:
            log("  " + line)
    rc = proc.wait()
    if rc not in ok_codes:
        tail = "\n".join(out[-15:])
        raise OpError(f"{cmd[0]} {cmd[1] if len(cmd) > 1 else ''} exited with {rc}\n{tail}".strip())
    return rc, "\n".join(out)


# ─── Facts ──────────────────────────────────────────────────────────────────

def _os_release() -> dict:
    data = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    data[k] = v.strip().strip('"')
    except OSError:
        pass
    return data


def family() -> str:
    if shutil.which("apt-get") and shutil.which("dpkg-query"):
        return "apt"
    if shutil.which("dnf"):
        return "dnf"
    raise OpError("Neither apt nor dnf found: this host's package manager isn't supported")


def _read(path: str) -> str:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def instance_id() -> str:
    """This installation's uuid: created once, then read back on every call.

    Reinstalling the agent keeps it. Two containers from one image on one kernel
    can share a machine id, a hostname and a boot id, but not this file, so the
    gateway can tell them apart when they enrol. If /etc is read-only, an id is
    still sent, but a new one is made each time the agent starts.
    """
    value = _read(INSTANCE_ID_PATH)
    try:
        uuid.UUID(value)
        return value
    except ValueError:
        pass
    value = str(uuid.uuid4())
    tmp = INSTANCE_ID_PATH + ".tmp"
    try:
        os.makedirs(os.path.dirname(INSTANCE_ID_PATH), mode=0o700, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(value + "\n")
        os.replace(tmp, INSTANCE_ID_PATH)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return value


def facts() -> dict:
    osr = _os_release()
    uptime = _read("/proc/uptime").split()
    booted = int(time.time() - float(uptime[0])) if uptime else None
    return {
        "hostname": socket.gethostname(),
        "machine_id": _read("/etc/machine-id"),
        "instance_id": instance_id(),
        "os_id": osr.get("ID", ""),
        "os_version": osr.get("VERSION_ID", ""),
        "os_codename": osr.get("VERSION_CODENAME", ""),
        "os_pretty": osr.get("PRETTY_NAME", ""),
        "family": family(),
        "kernel": os.uname().release,
        "boot_id": _read("/proc/sys/kernel/random/boot_id"),
        "booted_at": booted,
        "pkgops": VERSION,
    }


def is_kernel(name: str) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in KERNEL_PATTERNS)


# ─── snapd ──────────────────────────────────────────────────────────────────
# Snapd has a REST API on a Unix socket. Its JSON is read here rather than parsing
# `snap refresh --list`, whose output is for people and changes between versions.
# Only the CLI is used to change state (hold, unhold, refresh), so its progress
# lines reach the run log and an explicit refresh still works while auto-refreshes
# are held.

class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 30):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def snapd_available() -> bool:
    return os.path.exists(SNAPD_SOCKET)


def snapd_request(method: str, path: str, body: dict | None = None,
                  socket_path: str | None = None, timeout: float = 30) -> Any:
    """One request to snapd's REST API; returns the JSON ``result``."""
    conn = _UnixHTTPConnection(socket_path or SNAPD_SOCKET, timeout)
    try:
        payload = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        try:
            data = json.loads(raw.decode() or "{}")
        except ValueError as e:
            raise OpError(f"snapd sent no readable answer for {path}") from e
        if resp.status >= 400:
            message = ((data.get("result") or {}).get("message") if isinstance(data.get("result"), dict)
                       else data.get("result")) or data.get("status") or resp.reason
            raise OpError(f"snapd {method} {path}: {message}")
        return data.get("result") or {}
    except OSError as e:
        raise OpError(f"snapd didn't answer: {e}") from e
    finally:
        conn.close()


def _hold_forever(hold) -> bool:
    """snapd represents 'forever' as a time about 290 years away."""
    if not hold:
        return False
    if str(hold).lower() in ("forever", "indefinite"):
        return True
    try:
        return datetime.fromisoformat(str(hold).replace("Z", "+00:00")).year >= 2200
    except ValueError:
        return False


def snap_cli(args: list[str], log=None) -> tuple[int, str]:
    return run(["snap"] + args, log)


def _snap_services(snap: dict) -> list[str]:
    return [f"{snap['name']}.{app['name']}" for app in snap.get("apps") or []
            if app.get("daemon") and app.get("name")]


def _is_kernel_snap(snap: dict) -> bool:
    """Only a snap of type kernel replaces the kernel and needs a reboot.

    core22/core24 are base snaps: refreshing them never reboots the host."""
    return (snap.get("type") or snap.get("snap_type")) == "kernel"


def _hold_marked() -> bool:
    """True only when FleetWright wrote the marker for its own snap hold."""
    return os.path.exists(SNAP_HOLD_MARKER)


def _mark_hold() -> None:
    try:
        os.makedirs(os.path.dirname(SNAP_HOLD_MARKER), exist_ok=True)
        with open(SNAP_HOLD_MARKER, "w") as f:
            f.write("FleetWright put snap refreshes on hold here.\n")
    except OSError as e:
        raise OpError(f"couldn't record the snap hold: {e}") from e


def _unhold_snaps(log=None) -> None:
    """Unhold snap refreshes, whether or not FleetWright marked the hold."""
    snap_cli(["refresh", "--unhold"], log)
    try:
        os.remove(SNAP_HOLD_MARKER)
    except FileNotFoundError:
        pass


def _release_held_snaps(log=None) -> bool:
    """Release a hold FleetWright set, keeping an admin's own hold untouched."""
    if not _hold_marked():
        return False
    _unhold_snaps(log)
    return True


def snap_scan(log=_print_log, manage_snaps: bool = False, release_snaps: bool = False,
              adopt_legacy_hold: bool = False, release_unowned_hold: bool = False) -> dict:
    """Installed snaps, the ones that can be refreshed, and snapd's refresh settings.

    With manage_snaps, snapd's auto-refreshes are held indefinitely so only
    FleetWright's explicit refreshes install snaps. release_snaps removes a hold
    FleetWright set earlier (when management was turned off).

    An indefinite hold with no marker is not automatically ours: an admin could
    have set it before management was turned on. Report it as `unowned_hold`.
    The server may send a one-time `adopt_legacy_hold` for hosts that already
    managed snaps before markers existed; `release_unowned_hold` is an explicit
    operator release from the host page (PR #73 review)."""
    out: dict = {"present": False, "pending": [], "held": [], "refresh": {},
                 "unowned_hold": False,
                 "release": {"requested": bool(release_snaps or release_unowned_hold), "released": False},
                 "managed": bool(manage_snaps)}
    if not snapd_available():
        return out
    out["present"] = True
    try:
        info = snapd_request("GET", "/v2/system-info")
    except (OpError, ValueError) as e:
        # Still list snaps: a missing settings endpoint must not hide what's installed.
        out["error"] = f"snapd didn't report its settings: {str(e).splitlines()[0]}"
        info = {}
    refresh = dict(info.get("refresh") or {})
    out["refresh"] = {k: refresh.get(k, "") for k in ("timer", "schedule", "hold", "last", "next")}
    out["refresh"]["version"] = info.get("version") or ""

    if release_unowned_hold:
        # The operator saw the warning on the host page and explicitly asked
        # to release a hold we never marked as ours.
        try:
            _unhold_snaps(log)
            if log:
                log("snap auto-refreshes released by the operator")
            out["refresh"]["hold"] = ""
            out["unowned_hold"] = False
            out["unowned_hold_released"] = True
            out["managed"] = False
            out["managed_hold"] = False
            out["release"]["released"] = True
        except OpError as e:
            out["error"] = f"couldn't release the snap refresh hold: {str(e).splitlines()[0]}"
    elif manage_snaps and not _hold_forever(refresh.get("hold")):
        try:
            snap_cli(["refresh", "--hold"], log)
            if log:
                log("snap auto-refreshes held indefinitely (FleetWright installs them)")
            out["refresh"]["hold"] = "forever"
            out["managed_hold"] = True
            _mark_hold()
        except OpError as e:
            out["error"] = f"couldn't hold snap refreshes: {str(e).splitlines()[0]}"
    elif manage_snaps:
        forever = _hold_forever(refresh.get("hold"))
        if _hold_marked():
            out["managed_hold"] = True
        elif forever and adopt_legacy_hold:
            # Server evidence only: manage_snaps was already on before this
            # pkgops started writing markers. Never guess from the hold itself.
            out["legacy_hold_adoption_handled"] = True
            try:
                _mark_hold()
                out["managed_hold"] = True
                out["legacy_hold_adopted"] = True
                if log:
                    log("took ownership of a pre-marker FleetWright snap hold")
            except OpError as e:
                out["error"] = f"couldn't record the existing snap hold: {str(e).splitlines()[0]}"
        elif forever:
            # An admin's hold set before management was enabled: turning
            # management off must not release it (Stamp's #66 rule).
            out["unowned_hold"] = True
            out["managed_hold"] = False
            if log:
                log("snap auto-refreshes are held by someone other than FleetWright; "
                    "left alone (release it explicitly on the host page)")
        else:
            out["managed_hold"] = False
    elif release_snaps:
        if not _hold_marked():
            # Nothing of ours to unhold. Clear the pending flag so scans stop
            # retrying; an admin's own hold stays exactly as it is.
            out["release"]["released"] = True
            out["managed_hold"] = False
            if log:
                log("no FleetWright snap hold to release (an admin's hold is left alone)")
        else:
            try:
                if _release_held_snaps(log):
                    if log:
                        log("snap auto-refreshes released (FleetWright no longer manages snaps)")
                    out["refresh"]["hold"] = ""
                    out["unowned_hold"] = False
                    out["managed_hold"] = False
                    out["release"]["released"] = True
            except OpError as e:
                out["error"] = f"couldn't release the snap refresh hold: {str(e).splitlines()[0]}"

    try:
        installed = snapd_request("GET", "/v2/snaps") or []
        updates = snapd_request("GET", "/v2/find?select=refresh") or []
    except (OpError, ValueError) as e:
        out["error"] = f"snapd didn't list snaps: {str(e).splitlines()[0]}"
        return out
    if not isinstance(installed, list):
        installed = []
    if not isinstance(updates, list):
        updates = []

    by_name = {s.get("name"): s for s in installed if isinstance(s, dict) and s.get("name")}
    out["held"] = sorted(name for name, snap in by_name.items() if snap.get("hold"))
    for up in updates:
        if not isinstance(up, dict):
            continue
        name = up.get("name") or ""
        cur = by_name.get(name)
        if not cur:
            continue
        old, new = str(cur.get("revision") or ""), str(up.get("revision") or "")
        if not old or not new or old == new:
            continue
        snap_type = cur.get("type") or ""
        out["pending"].append({
            "name": name, "arch": "", "current": old, "available": new, "source": "snap",
            "channel": up.get("channel") or cur.get("tracking-channel") or "",
            "current_channel": cur.get("tracking-channel") or cur.get("channel") or "",
            "is_security": False, "is_kernel": _is_kernel_snap(cur),
            "kind": "snaps", "severity": None, "advisory": None,
            "services": _snap_services(cur), "snap_type": snap_type,
        })
    out["pending"].sort(key=lambda p: p["name"])
    if out["pending"] and log:
        n = len(out["pending"])
        log(f"{n} snap{'s' if n != 1 else ''} can be refreshed")
    return out


def snap_revisions() -> dict[str, str]:
    """Installed snap revisions, for the before/after diff of a refresh."""
    if not snapd_available():
        return {}
    try:
        installed = snapd_request("GET", "/v2/snaps") or []
    except (OpError, ValueError):
        return {}
    return {s["name"]: str(s.get("revision") or "") for s in installed
            if isinstance(s, dict) and s.get("name")}


def snap_install(chosen: list[dict], log) -> None:
    """Refresh each snap to the revision that was pending, one at a time, so the log
    says which services it restarts and a failure names the snap."""
    for p in chosen:
        name, rev = p["name"], str(p["available"])
        if not SNAP_NAME.match(name) or not SNAP_REVISION.match(rev):
            raise OpError(f"refusing odd snap name or revision: {name} {rev}")
        services = p.get("services") or []
        if services:
            log(f"  {name}: refresh will restart {', '.join(services)}")
        snap_cli(["refresh", name, f"--revision={rev}"], log)
        if services:
            log(f"  {name}: services restarted: {', '.join(services)}")


# ─── apt ────────────────────────────────────────────────────────────────────

# Inst openssl [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
_APT_INST = re.compile(r"^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) (.*?) \[([^\]]+)\]\)")


def parse_apt_simulation(text: str) -> list[dict]:
    pending = []
    for line in text.splitlines():
        m = _APT_INST.match(line)
        if not m:
            continue
        name, current, available, sources, arch = m.groups()
        pockets = [s.split("/", 1)[-1] for s in sources.split(", ")]
        security = any(p.endswith("-security") for p in pockets)
        pending.append({
            "name": name, "arch": arch, "current": current or None, "available": available,
            "source": ",".join(pockets), "source_pkg": "", "is_security": security,
            "is_kernel": is_kernel(name), "kind": "security" if security else "bugfix",
            "severity": None, "advisory": None,
        })
    return pending


def phased_updates_from_simulations(normal: str, with_phased: str) -> list[str]:
    """Upgrades apt only plans when phasing is ignored, sorted by package name.

    New packages in the second simulation are dependencies of those upgrades,
    not phased updates themselves.
    """
    normal_names = {p["name"] for p in parse_apt_simulation(normal)}
    return sorted({p["name"] for p in parse_apt_simulation(with_phased)
                   if p["current"] is not None and p["name"] not in normal_names})


def apt_installed() -> dict[str, str]:
    _, out = run(["dpkg-query", "-W", "-f", "${Package}:${Architecture} ${Version} ${db:Status-Abbrev}\n"],
                 quiet=True)
    found = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2].startswith("ii"):
            found[parts[0]] = parts[1]
    return found


def apt_source_packages(names: list[str]) -> dict[str, str]:
    """Binary package -> source package, from the installed package database.

    Ubuntu's CVE data is per source package (libssl3t64 comes from openssl), so
    the server needs this to look a binary update's severity up.
    """
    if not names:
        return {}
    _, out = run(["dpkg-query", "-W", "-f", "${Package}\t${Source}\n"], quiet=True)
    wanted, found = set(names), {}
    for line in out.splitlines():
        pkg, _, src = line.partition("\t")
        if pkg in wanted:
            found[pkg] = src.split(" ")[0] or pkg
    return found


def _apt_simulate_upgrade(log, extra_opts=()) -> str:
    _, out = run(["apt-get", "-s", "upgrade", "--with-new-pkgs"] + APT_OPTS[:2] + list(extra_opts),
                 log, env=APT_ENV, quiet=True)
    return out


def apt_scan(log, refresh: bool) -> tuple[list[dict], list[str]]:
    """Return (pending, phased updates Ubuntu is currently holding back).

    The normal simulation and the phased-inclusive one both go through the
    same helper, so #64's source-package lookup is kept while #14 detects
    what Ubuntu's phased rollout is holding back.
    """
    if refresh:
        run(["apt-get", "update", "-q"] + APT_OPTS[:2], log, env=APT_ENV)
    out = _apt_simulate_upgrade(log)
    pending = parse_apt_simulation(out)
    sources = apt_source_packages([p["name"] for p in pending])
    for p in pending:
        p["source_pkg"] = sources.get(p["name"], p["name"])
    try:
        all_out = _apt_simulate_upgrade(log, APT_PHASED_OPT)
    except (OpError, OSError) as e:
        if log:
            log("phased-update check unavailable: " + str(e).splitlines()[0])
        return pending, []
    return pending, phased_updates_from_simulations(out, all_out)


def apt_reboot_required() -> bool:
    return os.path.exists("/var/run/reboot-required")


def apt_holds() -> list[str]:
    _, out = run(["apt-mark", "showhold"], quiet=True)
    return [l.strip() for l in out.splitlines() if l.strip()]


def apt_install(chosen: list[dict], log) -> None:
    args = []
    for p in chosen:
        spec = f"{p['name']}:{p['arch']}" if p["arch"] not in ("all", "") else p["name"]
        args.append(f"{spec}={p['available']}")
    run(["apt-get", "-y", "-q"] + APT_OPTS + ["install", "--only-upgrade"] + args, log, env=APT_ENV)


# ─── dnf ────────────────────────────────────────────────────────────────────

def split_nevra(nevra: str) -> tuple[str, str, str]:
    """'NetworkManager-1:1.56.1-2.fc44.x86_64' -> ('NetworkManager', '1:1.56.1-2.fc44', 'x86_64')"""
    base, _, arch = nevra.rpartition(".")
    name, version, release = base.rsplit("-", 2)
    return name, f"{version}-{release}", arch


def parse_dnf_check_upgrade(text: str) -> list[dict]:
    pending = []
    for line in text.splitlines():
        parts = line.split()
        if line.startswith((" ", "\t")) or len(parts) != 3 or "." not in parts[0]:
            continue  # headers, "Obsoleting packages" continuation lines
        name, _, arch = parts[0].rpartition(".")
        pending.append({"name": name, "arch": arch, "current": None, "available": parts[1],
                        "source": parts[2], "source_pkg": "", "is_security": False,
                        "is_kernel": is_kernel(name), "kind": "bugfix", "severity": None,
                        "advisory": None})
    return pending


KIND_RANK = {"security": 3, "bugfix": 2, "unspecified": 2, "enhancement": 1, "newpackage": 1}


def merge_dnf_advisories(pending: list[dict], advisories: list[dict]) -> None:
    by_key = {(p["name"], p["arch"]): p for p in pending}
    best: dict = {}
    for adv in advisories:
        try:
            name, evr, arch = split_nevra(adv["nevra"])
        except (KeyError, ValueError):
            continue
        p = by_key.get((name, arch))
        if not p:
            continue
        kind = adv.get("type", "unspecified")
        sev = (adv.get("severity") or "").lower()
        sev = sev if sev in SEVERITY_ORDER else None
        rank = (KIND_RANK.get(kind, 0), SEVERITY_ORDER.get(sev or "", 0))
        if (name, arch) in best and best[(name, arch)] >= rank:
            continue
        best[(name, arch)] = rank
        p["kind"] = "bugfix" if kind == "unspecified" else kind
        p["is_security"] = kind == "security"
        p["severity"] = sev
        p["advisory"] = adv.get("name")


def dnf_installed() -> dict[str, str]:
    _, out = run(["rpm", "-qa", "--qf", "%{NAME}.%{ARCH} %{EPOCH}:%{VERSION}-%{RELEASE}\n"], quiet=True)
    found = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2:
            evr = parts[1][len("(none):"):] if parts[1].startswith("(none):") else parts[1]
            if evr.startswith("0:"):
                evr = evr[2:]
            # several installed kernels: keep the newest-listed one
            found[parts[0]] = evr
    return found


def dnf_scan(log, refresh: bool) -> list[dict]:
    if refresh:
        run(["dnf", "-q", "makecache"], log)
    _, out = run(["dnf", "-q", "check-upgrade"], log, ok_codes=(0, 100), quiet=True)
    pending = parse_dnf_check_upgrade(out)
    try:
        _, adv = run(["dnf", "-q", "advisory", "list", "--updates", "--json"], quiet=True)
        advisories = json.loads(adv or "[]")
    except (OpError, ValueError):
        # dnf4 (Rocky and Alma 9 and 10) has no `dnf advisory`; it has updateinfo.
        try:
            advisories = dnf4_advisories()
        except OpError as e:
            advisories = []
            if log:
                log(f"advisory data unavailable: {str(e).splitlines()[0]}")
    merge_dnf_advisories(pending, advisories)
    installed = dnf_installed()
    for p in pending:
        p["current"] = installed.get(f"{p['name']}.{p['arch']}")
    return pending


def dnf4_advisories() -> list[dict]:
    """dnf4 `updateinfo list --updates` lines: 'ID  Important/Sec.  NEVRA' for security
    updates, 'ID  bugfix  NEVRA' otherwise. Returns the dnf5 JSON shape."""
    _, out = run(["dnf", "-q", "updateinfo", "list", "--updates"], quiet=True)
    advisories = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        adv_id, kind_text, nevra = parts
        if kind_text.lower().endswith("/sec."):
            kind, severity = "security", kind_text.split("/", 1)[0].lower()
        else:
            kind, severity = kind_text.lower(), None
        advisories.append({"name": adv_id, "nevra": nevra, "type": kind, "severity": severity})
    return advisories


def dnf_reboot_required() -> bool:
    try:
        rc, out = run(["dnf", "-q", "needs-restarting", "-r"], ok_codes=(0, 1), quiet=True)
    except (OpError, FileNotFoundError):
        return False
    # dnf-utils isn't installed on some Rocky and Alma minimal images. dnf then exits 1
    # with "No such command", which must not read as "reboot required".
    if "No such command" in out:
        return False
    return rc == 1


def dnf_holds() -> list[str]:
    try:
        _, out = run(["dnf", "-q", "versionlock", "list"], quiet=True)
    except (OpError, FileNotFoundError):
        return []
    return [l.strip() for l in out.splitlines() if l.strip() and not l.startswith("#")]


def dnf_install(chosen: list[dict], log) -> None:
    run(["dnf", "-y", "upgrade"] + [f"{p['name']}-{p['available']}.{p['arch']}" for p in chosen], log)


# ─── Other tools that install updates ───────────────────────────────────────
# unattended-upgrades (Ubuntu, on by default) and dnf-automatic install updates by
# themselves. If one runs during a FleetWright install, its changes land in the
# before/after diff and are recorded as FleetWright's.

APT_UU_OFF_FILE = "/etc/apt/apt.conf.d/99fleetwright-no-unattended-upgrades"
# dnf5 (Fedora 41+) has one timer that installs only if apply_updates is on; dnf4
# (RHEL, older Fedora) also has one that always installs.
DNF_AUTO_TIMERS = {"dnf5-automatic.timer": "config", "dnf-automatic.timer": "config",
                   "dnf-automatic-install.timer": "always"}
DNF_AUTO_CONFS = ("/etc/dnf/automatic.conf", "/usr/share/dnf5/dnf5-plugins/automatic.conf")

# APT::Periodic::Unattended-Upgrade "1";
# Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";
_APT_CONF_LINE = re.compile(r'^(\S+?)(::)? "(.*)";$')


def parse_apt_config(text: str) -> tuple[str, list[str]]:
    """apt-config dump -> (APT::Periodic::Unattended-Upgrade, the origins unattended-upgrades takes)."""
    periodic, origins = "0", []
    for line in text.splitlines():
        m = _APT_CONF_LINE.match(line.strip())
        if not m:
            continue
        key, is_item, value = m.groups()
        if key == "APT::Periodic::Unattended-Upgrade":
            periodic = value
        elif is_item and key in ("Unattended-Upgrade::Allowed-Origins", "Unattended-Upgrade::Origins-Pattern"):
            origins.append(value)
    return periodic, origins


def uu_scope(origins: list[str]) -> str:
    """What unattended-upgrades installs. The release pocket itself (no suffix) never
    changes after release, so only -updates, -backports, -proposed or a pattern
    that doesn't name security count as 'other'."""
    other = any(re.search(r"-(updates|backports|proposed)\b", o)
                or ("=" in o and "security" not in o.lower()) for o in origins)
    return "security and other updates" if other else "security updates"


def parse_dnf_automatic_conf(text: str) -> tuple[bool, str]:
    """automatic.conf -> (apply_updates, upgrade_type)."""
    apply, kind, section = False, "default", ""
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("["):
            section = line.strip("[]").strip()
        elif "=" in line and section == "commands":
            k, v = (s.strip() for s in line.split("=", 1))
            if k == "apply_updates":
                apply = v.lower() in ("yes", "true", "1", "on")
            elif k == "upgrade_type":
                kind = v.lower()
    return apply, kind


def _unit_on(unit: str) -> bool:
    if not shutil.which("systemctl"):
        return False
    for verb, want in (("is-enabled", ("enabled", "enabled-runtime")), ("is-active", ("active",))):
        try:
            _, out = run(["systemctl", verb, unit], ok_codes=range(256), quiet=True)
        except (OpError, OSError):
            continue
        if out.strip().splitlines()[:1] and out.strip().splitlines()[0] in want:
            return True
    return False


def apt_auto_updates() -> list[dict]:
    if not shutil.which("unattended-upgrade"):
        return []
    _, out = run(["apt-config", "dump"], quiet=True)
    periodic, origins = parse_apt_config(out)
    timer = _unit_on("apt-daily-upgrade.timer")
    installs = periodic not in ("0", "") and timer
    if installs:
        detail = f"installs {uu_scope(origins)} daily"
    elif not timer:
        detail = "installed, but apt-daily-upgrade.timer is off"
    else:
        detail = "installed, but turned off (APT::Periodic::Unattended-Upgrade 0)"
    return [{"tool": "unattended-upgrades", "installs": installs, "detail": detail}]


def dnf_auto_updates() -> list[dict]:
    conf = next((_read(p) for p in DNF_AUTO_CONFS if os.path.exists(p)), "")
    apply, kind = parse_dnf_automatic_conf(conf)
    found, seen = [], set()
    for timer, mode in DNF_AUTO_TIMERS.items():
        if not _unit_on(timer):
            continue
        # On Fedora 41+ dnf-automatic.timer is an alias of dnf5-automatic.timer.
        _, real = run(["systemctl", "show", "-p", "Id", "--value", timer], ok_codes=range(256), quiet=True)
        if (real.strip() or timer) in seen:
            continue
        seen.add(real.strip() or timer)
        installs = mode == "always" or apply
        what = "security updates" if kind == "security" else "all updates"
        found.append({"tool": timer.removesuffix(".timer"), "installs": installs,
                      "detail": f"installs {what}" if installs else "downloads or notifies only (apply_updates = no)",
                      "unit": timer})
    return found


def auto_updates(fam: str) -> list[dict]:
    """Never fails a scan: a problem here is reported as an entry."""
    try:
        return apt_auto_updates() if fam == "apt" else dnf_auto_updates()
    except (OpError, OSError) as e:
        return [{"tool": "unknown", "installs": False, "detail": f"couldn't check: {str(e).splitlines()[0]}"}]


def op_auto_off(log=_print_log) -> dict:
    """Stop the tools above installing updates, then rescan. Reversible: delete the
    apt file, or systemctl enable --now the timer."""
    fam = family()
    log("▸ turn off automatic updates")
    found = [a for a in auto_updates(fam) if a["installs"]]
    if not found:
        log("nothing here installs updates by itself")
    elif fam == "apt":
        with open(APT_UU_OFF_FILE, "w") as f:
            f.write("// Written by FleetWright, which installs updates on this host.\n"
                    "// Delete this file to let unattended-upgrades install them again.\n"
                    'APT::Periodic::Unattended-Upgrade "0";\n')
        log(f"wrote {APT_UU_OFF_FILE}")
    else:
        for a in found:
            run(["systemctl", "disable", "--now", a["unit"]], log)
    if snapd_available():
        # Only release the hold marked as FleetWright's; an admin's own hold stays.
        try:
            if _release_held_snaps(log):
                log("released snap auto-refresh hold")
        except OpError as e:
            log(f"couldn't release snap refreshes: {str(e).splitlines()[0]}")
    return op_scan(log, refresh=False)


# ─── Choosing what to install ───────────────────────────────────────────────

def _matches(name: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(name, pat) for pat in patterns or ())


def select(pending: list[dict], selection: dict, held=()) -> tuple[list[dict], list[dict]]:
    """Returns (chosen, skipped). skipped items carry a 'why'."""
    mode = selection.get("mode", "all")
    exclude = list(selection.get("exclude") or []) + list(held or [])
    chosen, skipped = [], []
    pinned = {}
    if mode == "packages":
        pinned = {(p["name"], p.get("arch", "")): p.get("version") for p in selection.get("packages") or []}
        pinned.update({(p["name"], ""): p.get("version") for p in selection.get("packages") or []
                       if not p.get("arch")})
    kinds = set(selection.get("kinds") or [])
    min_sev = SEVERITY_ORDER.get((selection.get("min_severity") or "").lower(), 0)
    include = selection.get("include") or []

    for p in pending:
        if p["current"] is None:
            continue  # a new package (a new kernel): comes in as a dependency
        if _matches(p["name"], exclude):
            skipped.append(dict(p, why="excluded or held"))
            continue
        if mode == "all":
            if p.get("source") == "snap" and not selection.get("manage_snaps", True):
                skipped.append(dict(p, why="snap management is off"))
                continue
            chosen.append(p)
        elif mode == "packages":
            want = pinned.get((p["name"], p["arch"]), pinned.get((p["name"], "")))
            if want is None:
                continue
            if want != p["available"]:
                skipped.append(dict(p, why=f"pinned to {want}, now {p['available']}"))
                continue
            chosen.append(p)
        else:
            sev = SEVERITY_ORDER.get(p.get("severity") or "", 0)
            # No severity (all of Ubuntu, some Fedora advisories): counts as meeting any minimum.
            sev_ok = sev == 0 or sev >= min_sev
            is_snap = p.get("source") == "snap"
            take = ((("security" in kinds) and p["is_security"] and sev_ok)
                    or (("kernel" in kinds) and p["is_kernel"])
                    or (("bugfix" in kinds) and p["kind"] == "bugfix" and not p["is_security"]
                        and not is_snap)
                    or (("enhancement" in kinds) and p["kind"] == "enhancement")
                    or (("snaps" in kinds) and is_snap)
                    or _matches(p["name"], include))
            if take:
                chosen.append(p)
    for p in chosen:
        if p.get("source") == "snap":
            if not SNAP_NAME.match(p["name"]) or not SNAP_REVISION.match(str(p["available"])):
                raise OpError(f"refusing odd snap name or revision: {p['name']} {p['available']}")
        elif not PKG_NAME.match(p["name"]) or not PKG_VERSION.match(p["available"]):
            raise OpError(f"refusing odd package name or version: {p['name']} {p['available']}")
    return chosen, skipped


# ─── Operations ─────────────────────────────────────────────────────────────

def _summary(pending: list[dict]) -> dict:
    return {"pending_count": sum(1 for p in pending if p["current"] is not None),
            "security_count": sum(1 for p in pending if p["is_security"] and p["current"] is not None)}


def op_scan(log=_print_log, refresh: bool = True, manage_snaps: bool = False,
            release_snaps: bool = False, adopt_legacy_hold: bool = False,
            release_unowned_hold: bool = False) -> dict:
    fam = family()
    log(f"▸ scan ({fam})")
    if fam == "apt":
        pending, phased = apt_scan(log, refresh)
    else:
        pending, phased = dnf_scan(log, refresh), []
    reboot = apt_reboot_required() if fam == "apt" else dnf_reboot_required()
    holds = apt_holds() if fam == "apt" else dnf_holds()
    snap = snap_scan(log, manage_snaps=manage_snaps, release_snaps=release_snaps,
                     adopt_legacy_hold=adopt_legacy_hold, release_unowned_hold=release_unowned_hold)
    pending += snap["pending"]
    s = _summary(pending)
    log(f"{s['pending_count']} updates pending, {s['security_count']} security"
        + (" · reboot required" if reboot else ""))
    if phased:
        log(f"{len(phased)} held back by Ubuntu phasing")
    autos = auto_updates(fam)
    for a in autos:
        if a["installs"]:
            log(f"note: {a['tool']} {a['detail']}, outside FleetWright")
    return {"ok": True, "facts": facts(), "pending": pending, "reboot_required": reboot,
            "os_holds": holds, "phased_updates": phased, "auto_updates": autos,
            "snapd": snap, **s}


# ─── Pre-flight ─────────────────────────────────────────────────────────────

def low_disk(minimums: dict | None = None) -> list[str]:
    """One line for each filesystem with less free space than an install needs."""
    wanted = dict(MIN_FREE_MB)
    for path, mb in (minimums if isinstance(minimums, dict) else {}).items():
        if path in wanted and isinstance(mb, int):
            wanted[path] = mb               # 0 turns that check off
    low = []
    for path, mb in wanted.items():
        if mb <= 0 or (path != "/" and not os.path.ismount(path)):
            continue
        try:
            free = shutil.disk_usage(path).free // (1024 * 1024)
        except OSError:
            continue
        if free < mb:
            low.append(f"{path} has {free} MB free, needs {mb} MB")
    return low


def package_lock(fam: str) -> tuple[str, int] | None:
    """(program, pid) holding the package manager's lock, or None. Read from the
    kernel's lock list, so the lock itself is never touched."""
    inodes = set()
    for path in LOCK_FILES.get(fam, ()):
        try:
            st = os.stat(path)
        except OSError:
            continue
        inodes.add(f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}")
    try:
        with open(PROC_LOCKS) as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    for line in lines:
        # "1: POSIX  ADVISORY  WRITE 2214 08:02:1311 0 EOF"; a waiter has "->" after the number.
        parts = line.split()
        if len(parts) >= 6 and parts[1] != "->" and parts[5] in inodes and parts[4].isdigit():
            pid = int(parts[4])
            return _read(f"/proc/{pid}/comm") or "another process", pid
    return None


def preflight(fam: str, minimums: dict | None, log) -> None:
    """Fail early on a full disk. A held lock is only reported: the install already
    waits for it."""
    held = package_lock(fam)
    if held:
        log(f"note: the package manager lock is held by {held[0]} (pid {held[1]})")
    low = low_disk(minimums)
    if low:
        raise OpError("Not enough free disk space, nothing was installed: " + "; ".join(low))


def op_preflight(minimums: dict | None = None, log=_print_log) -> dict:
    """What an install would run into, without changing anything: filesystems short
    of space and whoever holds the package manager lock."""
    held = package_lock(family())
    low = low_disk(minimums)
    for line in low:
        log(line)
    if held:
        log(f"the package manager lock is held by {held[0]} (pid {held[1]})")
    return {"ok": True, "low": low, "lock": {"by": held[0], "pid": held[1]} if held else None}


def op_apply(selection: dict, log=_print_log) -> dict:
    fam = family()
    preflight(fam, selection.get("min_free_mb"), log)
    manage = bool(selection.get("manage_snaps"))
    before_scan = op_scan(log, refresh=True, manage_snaps=manage)
    chosen, skipped = select(before_scan["pending"], selection, selection.get("held") or [])
    skip_out = [{"name": s["name"], "why": s["why"]} for s in skipped]
    for s in skipped:
        log(f"skip {s['name']}: {s['why']}")
    if not chosen:
        log("▸ nothing to install")
        return dict(before_scan, changes=[], skipped=skip_out, planned=0)
    snaps = [p for p in chosen if p.get("source") == "snap"]
    pkgs = [p for p in chosen if p.get("source") != "snap"]
    log(f"▸ plan: {len(chosen)} update{'s' if len(chosen) != 1 else ''}")
    for p in chosen:
        log(f"  {p['name']:<28} {p['current']} → {p['available']}")
    before_snap = snap_revisions() if snaps else {}
    before = (apt_installed() if fam == "apt" else dnf_installed()) if pkgs else {}
    log("▸ apply")
    if pkgs:
        if fam == "apt":
            apt_install(pkgs, log)
        else:
            dnf_install(pkgs, log)
    if snaps:
        snap_install(snaps, log)
    after = (apt_installed() if fam == "apt" else dnf_installed()) if pkgs else {}
    after_snap = snap_revisions() if snaps else {}
    changes = [{"name": k, "from": before.get(k), "to": v, "source": fam}
               for k, v in sorted(after.items()) if before.get(k) != v]
    changes += [{"name": k, "from": v, "to": None, "source": fam}
                for k, v in sorted(before.items()) if k not in after]
    changes += [{"name": p["name"], "from": before_snap.get(p["name"]),
                 "to": after_snap.get(p["name"]), "source": "snap"} for p in snaps
                if after_snap.get(p["name"]) and after_snap.get(p["name"]) != before_snap.get(p["name"])]
    log("▸ verify")
    after_scan = op_scan(log, refresh=False, manage_snaps=manage)
    if any(p.get("is_kernel") and after_snap.get(p["name"]) != before_snap.get(p["name"])
           and after_snap.get(p["name"]) for p in snaps):
        # Only a kernel snap replaces the kernel; core/base snaps and services do
        # not reboot the host. A pending refresh alone never sets this flag.
        after_scan["reboot_required"] = True
    log(f"✓ {len(changes)} changed")
    return dict(after_scan, changes=changes, planned=len(chosen), skipped=skip_out)


SERVICE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")


def op_service(name: Any, log=_print_log) -> dict:
    """Is this one service running? Only the state is reported; nothing is changed.
    The name goes to systemctl as one argument, never through a shell."""
    if not isinstance(name, str) or not SERVICE_NAME.fullmatch(name):
        raise OpError("bad service name")
    log(f"$ systemctl is-active {name}")
    try:
        out = subprocess.run(["systemctl", "is-active", "--", name], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=30, errors="replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        raise OpError(f"can't ask systemd: {type(e).__name__}") from None
    state = (out.stdout or "").strip().splitlines()[:1]
    state = state[0] if state else "unknown"
    log(f"  {state}")
    return {"ok": state == "active", "state": state[:200]}


def op_reboot(log=_print_log) -> dict:
    log("▸ reboot in 5 seconds")
    boot_id = _read("/proc/sys/kernel/random/boot_id")
    if shutil.which("systemd-run"):
        run(["systemd-run", "--on-active=5", "--timer-property=AccuracySec=1s",
             "/usr/bin/systemctl", "reboot"], log)
    else:
        run(["shutdown", "-r", "+1"], log)
    return {"ok": True, "boot_id_before": boot_id}


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    op = argv[0]
    try:
        if op == "facts":
            result = {"ok": True, "facts": facts()}
        elif op == "scan":
            arg = json.loads(argv[1]) if len(argv) > 1 and argv[1] else {}
            if not isinstance(arg, dict):
                raise OpError("bad scan arguments")
            result = op_scan(manage_snaps=bool(arg.get("manage_snaps")),
                             release_snaps=bool(arg.get("release_snaps")),
                             adopt_legacy_hold=bool(arg.get("adopt_legacy_hold")),
                             release_unowned_hold=bool(arg.get("release_unowned_hold")))
        elif op == "preflight":
            arg = json.loads(argv[1]) if len(argv) > 1 and argv[1] else {}
            if not isinstance(arg, dict):
                raise OpError("bad preflight arguments")
            result = op_preflight(arg.get("min_free_mb"))
        elif op == "apply":
            result = op_apply(json.loads(argv[1]) if len(argv) > 1 else {"mode": "all"})
        elif op == "reboot":
            result = op_reboot()
        elif op == "service":
            arg = json.loads(argv[1]) if len(argv) > 1 and argv[1] else {}
            if not isinstance(arg, dict):
                raise OpError("bad service arguments")
            result = op_service(arg.get("name"))
        elif op == "auto_off":
            result = op_auto_off()
        else:
            result = {"ok": False, "error": f"unknown operation {op}"}
    except OpError as e:
        result = {"ok": False, "error": str(e)}
    except Exception as e:  # noqa: BLE001 - always end with a result line
        result = {"ok": False, "error": f"{type(e).__name__}: {e}"}
    print(RESULT_PREFIX + json.dumps(result), flush=True)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
