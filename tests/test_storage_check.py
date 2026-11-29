"""scripts/check-encrypted-storage.sh: the dm-crypt decision, with findmnt and lsblk faked.

CI has no LUKS disk, so the tool calls are replaced by stand-ins on PATH that print what
the test sets. The script's own logic is what's under test.
"""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check-encrypted-storage.sh"

FAKE_FINDMNT = """#!/bin/sh
printf '%s\\n' "$FAKE_SRC"
"""
FAKE_LSBLK = """#!/bin/sh
printf '%s\\n' "$FAKE_TYPES"
"""


@pytest.fixture
def fake_bin(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("findmnt", FAKE_FINDMNT), ("lsblk", FAKE_LSBLK)):
        tool = bin_dir / name
        tool.write_text(body)
        tool.chmod(0o755)
    return bin_dir


def run_check(fake_bin, target, src, types):
    env = {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
           "FAKE_SRC": src, "FAKE_TYPES": types}
    return subprocess.run(["bash", str(SCRIPT), str(target)], env=env,
                          capture_output=True, text=True)


def test_luks_device_passes(fake_bin, tmp_path):
    result = run_check(fake_bin, tmp_path, "/dev/mapper/data", "crypt\npart\ndisk\n")
    assert result.returncode == 0, result.stdout
    assert "ok" in result.stdout and "dm-crypt" in result.stdout


def test_plain_partition_fails(fake_bin, tmp_path):
    result = run_check(fake_bin, tmp_path, "/dev/nvme0n1p3", "part\ndisk\n")
    assert result.returncode == 1
    assert "not on dm-crypt" in result.stdout


def test_tmpfs_fails(fake_bin, tmp_path):
    result = run_check(fake_bin, tmp_path, "tmpfs", "")
    assert result.returncode == 1


def test_no_backing_device_fails(fake_bin, tmp_path):
    result = run_check(fake_bin, tmp_path, "", "")
    assert result.returncode == 1
    assert "no backing device" in result.stdout


def test_bind_mount_subpath_is_stripped(fake_bin, tmp_path):
    # findmnt shows a bind mount as /dev/x[/subdir]; the device is what counts.
    result = run_check(fake_bin, tmp_path, "/dev/mapper/data[/pg]", "crypt\n")
    assert result.returncode == 0, result.stdout


def test_missing_directory_fails(fake_bin, tmp_path):
    result = run_check(fake_bin, tmp_path / "absent", "/dev/mapper/data", "crypt\n")
    assert result.returncode == 1
    assert "not a directory" in result.stdout


def test_every_directory_is_checked(fake_bin, tmp_path):
    good, bad = tmp_path / "good", tmp_path / "bad"
    good.mkdir()
    bad.mkdir()
    env = {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
           "FAKE_SRC": "/dev/mapper/data", "FAKE_TYPES": "crypt\n"}
    # Same stand-in for both: the point is that one call checks each argument.
    result = subprocess.run(["bash", str(SCRIPT), str(good), str(bad)], env=env,
                            capture_output=True, text=True)
    assert result.stdout.count("on dm-crypt") == 2
    assert result.returncode == 0


def test_no_arguments_is_usage_error():
    result = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True)
    assert result.returncode == 2
