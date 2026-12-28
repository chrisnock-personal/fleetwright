"""Pre-flight checks before an install (#93): disk space and the package manager lock."""

import collections
import os

import pytest

from fleetwright import pkgops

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
