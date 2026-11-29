"""dnf4 (Rocky and Alma 9 and 10) in pkgops: security data from `dnf updateinfo`, and no
false "reboot required" when dnf-utils is missing. The sample output is from real Rocky 9.9
containers (tests/distro/run.sh)."""

from fleetwright import pkgops

UPDATEINFO = """\
RLSA-2026:100686 Important/Sec. curl-minimal-7.76.1-44.el9_9.1.x86_64
RLSA-2026:100679 Important/Sec. expat-2.5.0-9.el9_9.8.x86_64
RLSA-2026:100686 Important/Sec. libcurl-minimal-7.76.1-44.el9_9.1.x86_64
RLSA-2026:100487 Important/Sec. vim-minimal-2:8.2.2637-44.el9_9.x86_64
RLBA-2026:100111 bugfix bash-5.1.8-9.el9_9.x86_64
"""

CHECK_UPGRADE = """\

curl-minimal.x86_64                 7.76.1-44.el9_9.1                     baseos
expat.x86_64                        2.5.0-9.el9_9.8                       baseos
bash.x86_64                         5.1.8-9.el9_9                         baseos
"""


def _fake_run(responses):
    """Stub pkgops.run. responses maps a substring of the command line to (rc, output)
    or to an exception to raise. A non-zero rc outside ok_codes raises OpError, as run() does."""
    def fake(cmd, log=None, *, env=None, ok_codes=(0,), quiet=False):
        line = " ".join(cmd)
        for needle, result in responses.items():
            if needle in line:
                if isinstance(result, Exception):
                    raise result
                rc, out = result
                if rc not in ok_codes:
                    raise pkgops.OpError(f"{cmd[0]} exited with {rc}\n{out}")
                return rc, out
        raise AssertionError(f"unexpected command: {line}")
    return fake


def test_dnf4_updateinfo_lines_become_advisories(monkeypatch):
    monkeypatch.setattr(pkgops, "run", _fake_run({"updateinfo list": (0, UPDATEINFO)}))
    advisories = pkgops.dnf4_advisories()
    assert advisories[0] == {"name": "RLSA-2026:100686", "nevra": "curl-minimal-7.76.1-44.el9_9.1.x86_64",
                             "type": "security", "severity": "important"}
    assert advisories[-1] == {"name": "RLBA-2026:100111", "nevra": "bash-5.1.8-9.el9_9.x86_64",
                              "type": "bugfix", "severity": None}


def test_dnf_scan_uses_updateinfo_when_advisory_command_is_missing(monkeypatch):
    monkeypatch.setattr(pkgops, "run", _fake_run({
        "check-upgrade": (100, CHECK_UPGRADE),
        "advisory list": (1, "No such command: advisory."),
        "updateinfo list": (0, UPDATEINFO),
    }))
    monkeypatch.setattr(pkgops, "dnf_installed", lambda: {})
    pending = {p["name"]: p for p in pkgops.dnf_scan(None, refresh=False)}
    assert pending["curl-minimal"]["is_security"] is True
    assert pending["curl-minimal"]["severity"] == "important"
    assert pending["curl-minimal"]["advisory"] == "RLSA-2026:100686"
    assert pending["bash"]["is_security"] is False
    assert pending["bash"]["kind"] == "bugfix"


def test_dnf_scan_logs_when_no_advisory_source_works(monkeypatch):
    monkeypatch.setattr(pkgops, "run", _fake_run({
        "check-upgrade": (100, CHECK_UPGRADE),
        "advisory list": (1, "No such command: advisory."),
        "updateinfo list": (1, "No such command: updateinfo."),
    }))
    monkeypatch.setattr(pkgops, "dnf_installed", lambda: {})
    lines = []
    pending = pkgops.dnf_scan(lines.append, refresh=False)
    assert len(pending) == 3
    assert not any(p["is_security"] for p in pending)
    assert any("advisory data unavailable" in line for line in lines)


def test_reboot_is_not_reported_when_needs_restarting_is_missing(monkeypatch):
    monkeypatch.setattr(pkgops, "run", _fake_run({
        "needs-restarting": (1, "No such command: needs-restarting. Please use /usr/bin/dnf --help"),
    }))
    assert pkgops.dnf_reboot_required() is False


def test_reboot_reported_when_needs_restarting_says_so(monkeypatch):
    monkeypatch.setattr(pkgops, "run", _fake_run({"needs-restarting": (1, "Reboot is required")}))
    assert pkgops.dnf_reboot_required() is True


def test_no_reboot_when_needs_restarting_says_no(monkeypatch):
    monkeypatch.setattr(pkgops, "run", _fake_run({
        "needs-restarting": (0, "No core libraries or services have been updated since boot-up."),
    }))
    assert pkgops.dnf_reboot_required() is False
