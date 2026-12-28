"""Pre-flight checks before an install (#93): disk space and the package manager lock."""

import collections
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from fleetwright import pkgops, preflight

Usage = collections.namedtuple("Usage", "total used free")
MB = 1024 * 1024


@pytest.fixture
def disks(monkeypatch):
    free = {"/": 10_000, "/var": 10_000, "/boot": 500}
    mounts = set()
    monkeypatch.setattr(pkgops.shutil, "disk_usage", lambda p: Usage(0, 0, free[p] * MB))
    monkeypatch.setattr(pkgops.os.path, "ismount", lambda p: p in mounts)
    return free, mounts


def test_plenty_of_room(disks):
    disks[1].update({"/var", "/boot"})
    assert pkgops.low_disk() == []


@pytest.mark.parametrize("path,free,needs", [("/", 800, 2048), ("/var", 100, 2048), ("/boot", 40, 200)])
def test_each_filesystem_is_checked(disks, path, free, needs):
    disks[0][path] = free
    disks[1].update({"/var", "/boot"})
    assert pkgops.low_disk() == [f"{path} has {free} MB free, needs {needs} MB"]


def test_boot_inside_root_is_not_checked_twice(disks):
    disks[0]["/boot"] = 1
    assert pkgops.low_disk() == []


def test_limits_can_be_changed_or_turned_off(disks):
    disks[0]["/"] = 800
    assert pkgops.low_disk({"/": 500}) == []
    assert pkgops.low_disk({"/": 0}) == []
    assert pkgops.low_disk({"/": 900, "/etc": 1}) == ["/ has 800 MB free, needs 900 MB"]


@pytest.mark.parametrize("fam", ["apt", "dnf"])
def test_low_disk_stops_an_install_before_anything_runs(disks, monkeypatch, fam):
    disks[0]["/"] = 5
    monkeypatch.setattr(pkgops, "family", lambda: fam)
    monkeypatch.setattr(pkgops, "package_lock", lambda f: None)
    monkeypatch.setattr(pkgops, "op_scan", lambda *a, **k: pytest.fail("scanned on a full disk"))
    with pytest.raises(pkgops.OpError, match="/ has 5 MB free"):
        pkgops.op_apply({"mode": "all"}, lambda _line: None)


@pytest.mark.parametrize("fam", ["apt", "dnf"])
def test_a_held_lock_is_found_and_only_reported(disks, monkeypatch, tmp_path, fam):
    lock = tmp_path / "lock"
    lock.write_text("")
    st = os.stat(lock)
    node = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
    locks = tmp_path / "locks"
    locks.write_text(f"1: -> POSIX  ADVISORY  WRITE 9 {node} 0 EOF\n"
                     f"2: POSIX  ADVISORY  WRITE 2214 {node} 0 EOF\n")
    monkeypatch.setattr(pkgops, "LOCK_FILES", {fam: (str(lock), str(tmp_path / "missing"))})
    monkeypatch.setattr(pkgops, "PROC_LOCKS", str(locks))
    monkeypatch.setattr(pkgops, "_read", lambda p: "apt-get" if p == "/proc/2214/comm" else "")
    assert pkgops.package_lock(fam) == ("apt-get", 2214)
    lines = []
    pkgops.preflight(fam, None, lines.append)
    assert lines == ["note: the package manager lock is held by apt-get (pid 2214)"]


def test_a_real_lock_is_seen(monkeypatch, tmp_path):
    fcntl = pytest.importorskip("fcntl")
    if not os.path.exists("/proc/locks"):
        pytest.skip("no /proc/locks here")
    lock = tmp_path / "lock"
    monkeypatch.setattr(pkgops, "LOCK_FILES", {"apt": (str(lock),)})
    with open(lock, "w") as f:
        assert pkgops.package_lock("apt") is None
        fcntl.lockf(f, fcntl.LOCK_EX)
        assert pkgops.package_lock("apt")[1] == os.getpid()


# The check before a run starts (#93).

@pytest.mark.parametrize("held", [None, ("apt-get", 2214)])
def test_the_preflight_operation_reports_and_changes_nothing(disks, monkeypatch, held):
    disks[0]["/"] = 800
    monkeypatch.setattr(pkgops, "family", lambda: "apt")
    monkeypatch.setattr(pkgops, "package_lock", lambda fam: held)
    monkeypatch.setattr(pkgops, "run", lambda *a, **k: pytest.fail("preflight ran a command"))
    result = pkgops.op_preflight(None, lambda _line: None)
    assert result == {"ok": True, "low": ["/ has 800 MB free, needs 2048 MB"],
                      "lock": {"by": "apt-get", "pid": 2214} if held else None}


def _task(host_id, status="done", result=None, detail=None, group="web-tier", kind="security"):
    return {"host_id": host_id, "name": f"web-{host_id:02}", "group_name": group, "status": status,
            "detail": detail, "result": result, "created_at": datetime.now(timezone.utc),
            "args": {"check": "t", "kind": kind, "min_free_mb": {"/": 2048, "/var": 2048, "/boot": 200}}}


def test_only_a_host_that_answered_and_has_room_is_ready():
    check = preflight.summarize("t", [
        _task(1, result={"ok": True, "low": [], "lock": None}),
        _task(2, result={"ok": True, "low": ["/ has 800 MB free, needs 2048 MB"], "lock": None}),
        _task(3, result={"ok": True, "low": [], "lock": {"by": "apt", "pid": 2214}}),
        _task(4, result={"not_checked": "the agent is not connected"}),
        _task(5, "failed", {"ok": False, "error": "unknown operation preflight"}),
        _task(6, "failed", detail="The agent disconnected before finishing"),
        _task(7, result={"ok": True}),  # an answer without a disk result proves nothing
        _task(8, "queued"),
    ])
    assert [h["state"] for h in check["hosts"]] == [
        "ready", "skipped", "ready", "not_checked", "not_checked", "not_checked", "not_checked", "checking"]
    assert "rerun the agentless install" in check["hosts"][4]["why"]
    assert check["name"] == "web-tier, 8 hosts" and check["answered"] == 7
    assert check["rule"] == "at least 2 GB on / and /var, at least 200 MB on /boot"
    everyone = [str(i) for i in range(1, 9)]
    # A held lock doesn't stop a host; a full disk does, even if asked for by hand.
    assert preflight.to_start(check, everyone, []) == [1, 3]
    assert preflight.to_start(check, everyone, ["2", "4"]) == [1, 3, 4]
    # Only what the page showed as ready runs.
    assert preflight.to_start(check, ["1"], []) == [1]


@pytest.mark.parametrize("host,why", [
    ({"mode": "ssh", "credential_id": 1}, None),
    ({"mode": "ssh", "credential_id": None}, "no SSH key"),
    ({"mode": "agent", "agent_version": "0.4.5", "agent_bundle": "x", "agent_connected": True}, None),
    ({"mode": "agent", "agent_version": "0.4.4", "agent_bundle": "x", "agent_connected": True}, "update the agent"),
    ({"mode": "agent", "agent_version": "0.2.4", "agent_bundle": None, "agent_connected": True}, "older than 0.3.0"),
    ({"mode": "agent", "agent_version": "0.4.5", "agent_bundle": "x", "agent_connected": False}, "not connected"),
])
def test_which_hosts_can_be_asked(host, why):
    got = preflight.cannot_check(host)
    assert got is None if why is None else why in got


def test_the_shipped_agent_knows_the_preflight_operation():
    agent = (Path(__file__).resolve().parents[1] / "agent" / "fleetwright_agent.py").read_text()
    version = re.search(r'^AGENT_VERSION = "([^"]+)"', agent, re.M).group(1)
    assert preflight._version(version) >= preflight.FIRST_AGENT
    assert 'if op == "preflight":' in agent
