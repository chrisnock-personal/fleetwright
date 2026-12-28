"""cull_backups in backup/backup.sh (issue #99): age and size limits for backups,
both off by default, newest always kept. Runs the function alone in a temp folder."""

import os
import re
import shutil
import subprocess
import tempfile
import time

import pytest

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "backup", "backup.sh")
DAY = 86400


def _function_text():
    text = open(SCRIPT).read()
    m = re.search(r"^cull_backups\(\) \{\n.*?^\}\n", text, re.S | re.M)
    assert m, "cull_backups not found in backup.sh"
    return m.group(0)


def _run(folder, env_extra):
    script = f'DIR="{folder}"\n{_function_text()}\ncull_backups\n'
    env = {"PATH": os.environ["PATH"], **env_extra}
    return subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, check=True).stdout


def _backup(folder, name, size, days_old):
    path = os.path.join(folder, name)
    with open(path, "wb") as f:
        f.write(b"x" * size)
    t = time.time() - days_old * DAY
    os.utime(path, (t, t))
    return path


@pytest.fixture
def folder():
    d = tempfile.mkdtemp()
    yield d
    shutil.rmtree(d, ignore_errors=True)


def test_off_by_default_removes_nothing(folder):
    old = _backup(folder, "fleetwright-20200101-000000.tar.age", 10, 900)
    _run(folder, {})
    assert os.path.exists(old)


def test_age_limit_removes_old_but_keeps_newest(folder):
    old = _backup(folder, "fleetwright-20260101-000000.tar.age", 10, 60)
    mid = _backup(folder, "fleetwright-20261201-000000.tar.age", 10, 20)
    new = _backup(folder, "fleetwright-20261220-000000.tar.age", 10, 1)
    out = _run(folder, {"BACKUP_MAX_AGE_DAYS": "30"})
    assert not os.path.exists(old)
    assert os.path.exists(mid) and os.path.exists(new)
    assert "older than the age limit" in out


def test_newest_is_kept_even_when_over_age(folder):
    only = _backup(folder, "fleetwright-20250101-000000.tar.age", 10, 900)
    _run(folder, {"BACKUP_MAX_AGE_DAYS": "30"})
    assert os.path.exists(only)


def test_size_limit_over_cap_removes_oldest_keeps_newest(folder):
    # Sparse files: stat reports the apparent size, so 3 x 2 GiB is over a 2 GB cap.
    names = ["fleetwright-20261201-000000.tar.age", "fleetwright-20261210-000000.tar.age",
             "fleetwright-20261220-000000.tar.age"]
    paths = []
    for i, n in enumerate(names):
        p = os.path.join(folder, n)
        with open(p, "wb") as f:
            f.truncate(2 * 1024**3)
        t = time.time() - (3 - i) * DAY
        os.utime(p, (t, t))
        paths.append(p)
    out = _run(folder, {"BACKUP_MAX_GB": "2"})
    left = sorted(os.listdir(folder))
    assert left == [names[2]]
    assert "over the size limit" in out


def test_symlink_and_foreign_files_are_left_alone(folder, tmp_path):
    # A symlink named like a backup, pointing at a file outside the folder, must not be
    # followed or removed; a file the tool did not make is never matched.
    outside = tmp_path / "outside.tar.age"
    outside.write_bytes(b"x" * 10)
    t = time.time() - 900 * DAY
    os.utime(outside, (t, t))
    link = os.path.join(folder, "fleetwright-20250101-000000.tar.age")
    os.symlink(str(outside), link)
    foreign = _backup(folder, "notes-20200101.tar.age", 10, 900)
    _backup(folder, "fleetwright-20261220-000000.tar.age", 10, 1)
    _run(folder, {"BACKUP_MAX_AGE_DAYS": "30"})
    assert os.path.islink(link)
    assert outside.exists()
    assert os.path.exists(foreign)
