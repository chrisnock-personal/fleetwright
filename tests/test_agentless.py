"""Agentless hosts run a root-owned pkgops copy: the worker never pipes source to
sudo python3, and the host installer narrows sudo to that one file."""

import asyncio
import hashlib
import json
import os
import shlex
import stat
import subprocess
from pathlib import Path

import pytest

from fleetwright import gateway, pkgops, sshrun
from fleetwright.pkgops import RESULT_PREFIX

ROOT = Path(__file__).resolve().parent.parent
INSTALLER = ROOT / "agentless" / "install.sh"
PKGOPS_SOURCE = ROOT / "fleetwright" / "pkgops.py"


# ─── The command the worker sends over SSH ───────────────────────────────────

class _Stdin:
    def __init__(self):
        self.writes = []

    def write(self, data):
        self.writes.append(data)

    def write_eof(self):
        self.writes.append("<eof>")


class _Stdout:
    def __init__(self, lines):
        self.lines = lines

    def __aiter__(self):
        async def rows():
            for line in self.lines:
                yield line
        return rows()


class _Proc:
    def __init__(self, lines, status=0):
        self.stdin = _Stdin()
        self.stdout = _Stdout(lines)
        self.status = status
        self.exit_status = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def wait(self):
        self.exit_status = self.status
        return self.status


class _Conn:
    def __init__(self, lines, status=0):
        self.command = None
        self.proc = None
        self.lines = lines
        self.status = status

    def create_process(self, line, stderr=None):
        self.command = line
        self.proc = _Proc(self.lines, self.status)
        return self.proc


def _as(username, monkeypatch):
    async def credential(_host):
        return {"username": username}
    monkeypatch.setattr(sshrun, "_credential", credential)


def _result(**data):
    return RESULT_PREFIX + json.dumps(dict({"ok": True}, **data))


@pytest.mark.parametrize("username,prefix", [("fleetwright", "sudo -n "), ("root", "")])
def test_the_worker_runs_only_the_installed_copy(username, prefix, monkeypatch):
    _as(username, monkeypatch)
    conn = _Conn([_result()])
    asyncio.run(sshrun.run_pkgops({"credential_id": 1}, "scan", None, _noop, conn))

    assert conn.command == prefix + f"{sshrun.PKGOPS_PATH} scan"
    assert "python3" not in conn.command
    assert conn.proc.stdin.writes == []          # no script is sent over SSH


async def _noop(_line):
    pass


def test_the_selection_is_one_quoted_argument(monkeypatch):
    _as("fleetwright", monkeypatch)
    conn = _Conn([_result()])
    selection = {"mode": "packages", "packages": [{"name": "curl", "version": "8.0"}]}
    outcome = asyncio.run(sshrun.run_pkgops(
        {"credential_id": 1}, "apply", selection, _noop, conn))

    assert outcome["ok"]
    assert conn.command == (f"sudo -n {sshrun.PKGOPS_PATH} apply "
                            + shlex.quote(json.dumps(selection)))


def test_a_host_without_the_installed_copy_gets_an_actionable_error(monkeypatch):
    _as("fleetwright", monkeypatch)
    conn = _Conn(["sudo: a password is required"], status=1)
    outcome = asyncio.run(sshrun.run_pkgops({"credential_id": 1}, "scan", None, _noop, conn))

    assert not outcome["ok"]
    assert "not python3" in outcome["error"]
    assert "docs/agentless.md" in outcome["error"]


def test_an_old_copy_on_the_host_is_reported_in_the_task_log(monkeypatch):
    _as("fleetwright", monkeypatch)
    lines = []
    conn = _Conn([_result(facts={"pkgops": "0.2.1"})])

    async def log(line):
        lines.append(line)

    asyncio.run(sshrun.run_pkgops({"credential_id": 1}, "scan", None, log, conn))

    assert any("rerun the agentless installer" in line for line in lines)


# ─── Serving the installer ───────────────────────────────────────────────────

def test_the_served_installer_has_a_pinned_url_and_a_checksum(monkeypatch):
    monkeypatch.setattr(gateway.config, "PUBLIC_URL", "https://fw.example:8443")
    monkeypatch.setattr(gateway, "server_pin", lambda: "abc123")
    response = asyncio.run(gateway.agentless_install_script())
    text = response.body.decode()

    assert "@@SERVER@@" not in text
    assert "@@PIN@@" not in text
    assert "@@PKGOPS_SHA256@@" not in text
    assert "${FW_PIN:-abc123}" in text   # fetch() adds sha256// when it calls curl
    assert 'SERVER="${FW_SERVER:-https://fw.example:8443}"' in text
    assert 'fetch "$SERVER/agentless/pkgops.py"' in text
    assert gateway.pkgops_sha256() in text


def test_the_install_command_pins_the_server_key(monkeypatch):
    monkeypatch.setattr(gateway.config, "PUBLIC_URL", "https://fw.example:8443")
    monkeypatch.setattr(gateway, "server_pin", lambda: "abc123")
    assert gateway.agentless_install_command("fwadmin") == (
        "curl -fsSL -k --pinnedpubkey 'sha256//abc123' "
        "https://fw.example:8443/agentless/install.sh | sudo sh -s -- fwadmin")


def test_the_install_command_is_explicit_about_plain_http(monkeypatch):
    monkeypatch.setattr(gateway.config, "PUBLIC_URL", "http://fw.example:8080")
    assert gateway.agentless_install_command().endswith(
        "http://fw.example:8080/agentless/install.sh | sudo sh -s -- fleetwright --insecure")


# ─── Running the installer ───────────────────────────────────────────────────

def _install(tmp_path, monkeypatch, *, user="fwtest", sha=None, legacy=None,
             source=PKGOPS_SOURCE, visudo_fail=False):
    """Run the real installer against a scratch /opt and /etc/sudoers.d."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    curl = bin_dir / "curl"
    curl.write_text("""#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    *) shift ;;
  esac
done
cp "$FW_TEST_PKGOPS_SRC" "$out"
""")
    curl.chmod(0o755)
    # The installer needs root in production; the unit test uses scratch paths.
    fake_id = bin_dir / "id"
    fake_id.write_text('#!/bin/sh\n[ "${1:-}" = "-u" ] && exec /usr/bin/id -u\nexit 0\n')
    fake_id.chmod(0o755)
    if visudo_fail:
        visudo = bin_dir / "visudo"
        visudo.write_text("#!/bin/sh\nexit 1\n")
        visudo.chmod(0o755)

    dir_ = tmp_path / "opt" / "fleetwright-agentless"
    sudoers_dir = tmp_path / "etc" / "sudoers.d"
    sudoers_dir.mkdir(parents=True, exist_ok=True)
    if legacy is not None:
        target = sudoers_dir / "fleetwright"
        if target.exists():                 # a previous run left it 0440
            target.chmod(0o644)
        target.write_text(legacy)

    env = dict(os.environ)
    env.update({
        "PATH": str(bin_dir) + os.pathsep + env["PATH"],
        "FW_ALLOW_NONROOT": "1",
        "FW_SERVER": "https://fw.example:8443",
        "FW_PIN": "",
        "FW_SHA256": sha if sha is not None else hashlib.sha256(source.read_bytes()).hexdigest(),
        "FW_TEST_PKGOPS_SRC": str(source),
        "FW_AGENTLESS_DIR": str(dir_),
        "FW_SUDOERS_DIR": str(sudoers_dir),
    })
    run = subprocess.run(["sh", str(INSTALLER), user], env=env, capture_output=True, text=True)
    return run, dir_ / "pkgops.py", sudoers_dir / "fleetwright"


def test_installer_has_valid_shell_syntax():
    subprocess.run(["sh", "-n", str(INSTALLER)], check=True)


def test_installer_replaces_the_broad_rule_and_is_idempotent(tmp_path, monkeypatch):
    legacy = ("# from the old setup\n"
              "fwtest ALL=(root) NOPASSWD: /usr/bin/python3\n"
              "Cmnd_Alias KEEP = /bin/true\n")
    run, copy, sudoers = _install(
        tmp_path, monkeypatch, legacy=legacy)
    assert run.returncode == 0, run.stderr
    assert copy.read_bytes() == PKGOPS_SOURCE.read_bytes()
    assert stat.S_IMODE(copy.stat().st_mode) == 0o755

    rules = sudoers.read_text()
    assert "/usr/bin/python3" not in rules
    assert "Cmnd_Alias KEEP = /bin/true" in rules
    assert f"fwtest ALL=(root) NOPASSWD: {copy.parent}/pkgops.py\n" in rules
    assert f"fwtest ALL=(root) NOPASSWD: {copy.parent}/pkgops.py *\n" in rules
    assert stat.S_IMODE(sudoers.stat().st_mode) == 0o440
    before = (copy.read_bytes(), rules)

    again, copy, sudoers = _install(tmp_path, monkeypatch)   # leave the generated rule in place
    assert again.returncode == 0, again.stderr
    assert (copy.read_bytes(), sudoers.read_text()) == before


def test_running_for_another_user_revokes_the_old_narrow_rule(tmp_path, monkeypatch):
    _install(tmp_path, monkeypatch, user="fwtest")
    run, _copy, sudoers = _install(tmp_path, monkeypatch, user="other")
    assert run.returncode == 0, run.stderr
    rules = sudoers.read_text()
    assert "fwtest ALL=" not in rules
    assert "other ALL=(root) NOPASSWD:" in rules


def test_a_bad_download_changes_nothing(tmp_path, monkeypatch):
    dir_ = tmp_path / "opt" / "fleetwright-agentless"
    dir_.mkdir(parents=True)
    copy = dir_ / "pkgops.py"
    copy.write_bytes(b"the old copy\n")
    run, copy, sudoers = _install(tmp_path, monkeypatch, sha="0" * 64)
    assert run.returncode != 0
    assert "nothing was changed" in run.stderr
    assert copy.read_bytes() == b"the old copy\n"
    assert not sudoers.exists()


def test_a_failed_sudoers_check_keeps_the_old_rule(tmp_path, monkeypatch):
    legacy = "fwtest ALL=(root) NOPASSWD: /usr/bin/python3\n"
    run, _copy, sudoers = _install(
        tmp_path, monkeypatch, legacy=legacy, visudo_fail=True)
    assert run.returncode != 0
    assert "old rule was left in place" in run.stderr
    assert sudoers.read_text() == legacy
