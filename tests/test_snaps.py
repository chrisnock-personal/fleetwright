"""Snaps: snapd's Unix-socket API, FleetWright's hold, selection, apply and display."""

import asyncio
import importlib.util
import json
import os
import socketserver
import tempfile
import sys
import threading
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler

import pytest
from starlette.requests import Request

from fleetwright import actions, fleet, gateway, pkgops, webcommon
from fleetwright.actions.core import Principal

SYSTEM_INFO = {"version": "2.68.4", "refresh": {"timer": "daily", "schedule": "daily,00:00",
                                               "hold": "", "last": "", "next": ""}}
INSTALLED = [
    {"name": "lxd", "revision": "100", "type": "app", "tracking-channel": "5.21/stable",
     "apps": [{"name": "daemon", "daemon": "simple"}, {"name": "lxc", "daemon": None}]},
    {"name": "certbot", "revision": "7", "type": "app", "tracking-channel": "latest/stable", "apps": []},
    {"name": "core22", "revision": "1500", "type": "os", "tracking-channel": "latest/stable", "apps": []},
]
REFRESH = [
    {"name": "lxd", "revision": "101", "channel": "5.21/stable"},
    {"name": "certbot", "revision": "8", "channel": "latest/stable"},
    {"name": "core22", "revision": "1501", "channel": "latest/stable"},
]


class SnapdHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        result = self.server.responses.get(path, [])
        raw = json.dumps({"type": "sync", "status-code": 200, "status": "OK", "result": result}).encode()
        self.send_response(getattr(self.server, "status", 200))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args):
        pass


@pytest.fixture
def snapd(monkeypatch):
    """A real HTTP server on a real Unix socket: the code under test uses stdlib only."""
    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True

    # AF_UNIX addresses cap at ~108 bytes; pytest's tmp_path is often longer.
    path = os.path.join(tempfile.gettempdir(), f"fw-snapd-{uuid.uuid4().hex[:10]}.sock")
    server = Server(path, SnapdHandler)
    server.responses = {"/v2/system-info": SYSTEM_INFO, "/v2/snaps": INSTALLED,
                        "/v2/find": REFRESH}
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(pkgops, "SNAPD_SOCKET", path)
    yield server
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)
    os.unlink(path)


def _snap(name="lxd", current="100", available="101", snap_type="app"):
    return {"name": name, "arch": "", "current": current, "available": available,
            "source": "snap", "channel": "5.21/stable", "current_channel": "5.21/stable",
            "is_security": False, "is_kernel": snap_type == "kernel", "kind": "snaps",
            "severity": None, "advisory": None, "services": [f"{name}.daemon"],
            "snap_services": [f"{name}.daemon"], "snap_type": snap_type}


def _quiet(_line):
    pass


def test_snapd_request_reads_json_over_the_unix_socket(snapd):
    assert pkgops.snapd_request("GET", "/v2/system-info") == SYSTEM_INFO
    assert [s["name"] for s in pkgops.snapd_request("GET", "/v2/snaps")] == ["lxd", "certbot", "core22"]
    assert [s["name"] for s in pkgops.snapd_request("GET", "/v2/find?select=refresh")] == \
        ["lxd", "certbot", "core22"]


def test_snapd_request_reports_an_error_body(snapd):
    snapd.responses["/v2/broken"] = {"message": "no such thing"}
    snapd.status = 404
    with pytest.raises(pkgops.OpError, match="no such thing"):
        pkgops.snapd_request("GET", "/v2/broken")


def test_scan_lists_snaps_with_revisions_channels_and_services(snapd):
    result = pkgops.snap_scan(_quiet)
    assert result["present"] and result["refresh"]["timer"] == "daily"
    assert result["refresh"]["version"] == "2.68.4"
    assert result["pending"] == [
        {"name": "certbot", "arch": "", "current": "7", "available": "8", "source": "snap",
         "channel": "latest/stable", "current_channel": "latest/stable", "is_security": False,
         "is_kernel": False, "kind": "snaps", "severity": None, "advisory": None,
         "services": [], "snap_type": "app"},
        {"name": "core22", "arch": "", "current": "1500", "available": "1501", "source": "snap",
         "channel": "latest/stable", "current_channel": "latest/stable", "is_security": False,
         "is_kernel": False, "kind": "snaps", "severity": None, "advisory": None,
         "services": [], "snap_type": "os"},
        {"name": "lxd", "arch": "", "current": "100", "available": "101", "source": "snap",
         "channel": "5.21/stable", "current_channel": "5.21/stable", "is_security": False,
         "is_kernel": False, "kind": "snaps", "severity": None, "advisory": None,
         "services": ["lxd.daemon"], "snap_type": "app"},
    ]


def test_scan_reports_held_snaps_and_a_hold_snapd_set(snapd):
    snapd.responses["/v2/system-info"] = dict(SYSTEM_INFO, refresh=dict(SYSTEM_INFO["refresh"],
                                                                        hold="2316-01-01T00:00:00Z"))
    snapd.responses["/v2/snaps"] = [dict(s, hold="forever") if s["name"] == "certbot" else s
                                    for s in INSTALLED]
    result = pkgops.snap_scan(_quiet)
    assert result["held"] == ["certbot"]
    assert pkgops._hold_forever(result["refresh"]["hold"])
    assert not pkgops._hold_forever("2026-12-01T00:00:00Z")


def test_managing_snaps_holds_auto_refreshes_and_marks_the_hold(snapd, monkeypatch, tmp_path):
    marker = tmp_path / "snap-hold"
    monkeypatch.setattr(pkgops, "SNAP_HOLD_MARKER", str(marker))
    calls = []
    monkeypatch.setattr(pkgops, "snap_cli", lambda args, log=None: calls.append(args) or (0, ""))
    result = pkgops.snap_scan(_quiet, manage_snaps=True)
    assert calls == [["refresh", "--hold"]]
    assert result["managed"] and result["managed_hold"]
    assert result["refresh"]["hold"] == "forever" and marker.exists()


def test_a_second_scan_does_not_repeat_the_hold(snapd, monkeypatch, tmp_path):
    snapd.responses["/v2/system-info"] = dict(SYSTEM_INFO, refresh=dict(SYSTEM_INFO["refresh"],
                                                                        hold="2316-01-01T00:00:00Z"))
    marker = tmp_path / "snap-hold"
    marker.write_text("FleetWright hold\n")
    monkeypatch.setattr(pkgops, "SNAP_HOLD_MARKER", str(marker))
    calls = []
    monkeypatch.setattr(pkgops, "snap_cli", lambda args, log=None: calls.append(args) or (0, ""))
    result = pkgops.snap_scan(_quiet, manage_snaps=True)
    assert calls == []
    assert result["managed"] and result["managed_hold"] and marker.exists()


def test_an_unmarked_hold_is_reported_and_never_adopted_on_the_host(snapd, monkeypatch, tmp_path):
    """An admin's hold from before management was enabled stays theirs (#73 review)."""
    snapd.responses["/v2/system-info"] = dict(SYSTEM_INFO, refresh=dict(SYSTEM_INFO["refresh"],
                                                                        hold="2316-01-01T00:00:00Z"))
    marker = tmp_path / "snap-hold"
    monkeypatch.setattr(pkgops, "SNAP_HOLD_MARKER", str(marker))
    calls = []
    monkeypatch.setattr(pkgops, "snap_cli", lambda args, log=None: calls.append(args) or (0, ""))
    result = pkgops.snap_scan(_quiet, manage_snaps=True)
    assert calls == [] and not marker.exists()
    assert result["unowned_hold"] and not result["managed_hold"]
    assert not result.get("legacy_hold_adopted")


def test_a_legacy_hold_is_adopted_once_when_the_server_says_so(snapd, monkeypatch, tmp_path):
    """Only hosts managed before markers existed get the one-shot adopt flag."""
    snapd.responses["/v2/system-info"] = dict(SYSTEM_INFO, refresh=dict(SYSTEM_INFO["refresh"],
                                                                        hold="2316-01-01T00:00:00Z"))
    marker = tmp_path / "snap-hold"
    monkeypatch.setattr(pkgops, "SNAP_HOLD_MARKER", str(marker))
    calls = []
    monkeypatch.setattr(pkgops, "snap_cli", lambda args, log=None: calls.append(args) or (0, ""))
    result = pkgops.snap_scan(_quiet, manage_snaps=True, adopt_legacy_hold=True)
    assert calls == [] and marker.exists()
    assert result["legacy_hold_adoption_handled"] and result["legacy_hold_adopted"]
    assert result["managed_hold"] and not result["unowned_hold"]
    # Once the server clears the flag, the marked hold stays ours without re-adopting.
    again = pkgops.snap_scan(_quiet, manage_snaps=True)
    assert again["managed_hold"] and not again["unowned_hold"]
    assert not again.get("legacy_hold_adoption_handled")
    released = pkgops.snap_scan(_quiet, release_snaps=True)
    assert calls == [["refresh", "--unhold"]] and not marker.exists()
    assert released["release"] == {"requested": True, "released": True}


def test_an_operator_can_explicitly_release_an_unowned_hold(snapd, monkeypatch, tmp_path):
    snapd.responses["/v2/system-info"] = dict(SYSTEM_INFO, refresh=dict(SYSTEM_INFO["refresh"],
                                                                        hold="2316-01-01T00:00:00Z"))
    marker = tmp_path / "snap-hold"
    monkeypatch.setattr(pkgops, "SNAP_HOLD_MARKER", str(marker))
    calls = []
    monkeypatch.setattr(pkgops, "snap_cli", lambda args, log=None: calls.append(args) or (0, ""))
    result = pkgops.snap_scan(_quiet, manage_snaps=False, release_unowned_hold=True)
    assert calls == [["refresh", "--unhold"]] and not marker.exists()
    assert result["unowned_hold_released"] and not result["unowned_hold"]
    assert result["refresh"]["hold"] == ""
    assert result["release"] == {"requested": True, "released": True}


def test_turning_management_off_releases_the_hold_once(snapd, monkeypatch, tmp_path):
    snapd.responses["/v2/system-info"] = dict(SYSTEM_INFO, refresh=dict(SYSTEM_INFO["refresh"],
                                                                        hold="2316-01-01T00:00:00Z"))
    marker = tmp_path / "snap-hold"
    marker.write_text("FleetWright hold\n")
    monkeypatch.setattr(pkgops, "SNAP_HOLD_MARKER", str(marker))
    calls = []
    monkeypatch.setattr(pkgops, "snap_cli", lambda args, log=None: calls.append(args) or (0, ""))
    result = pkgops.snap_scan(_quiet, release_snaps=True)
    assert calls == [["refresh", "--unhold"]] and not marker.exists()
    assert not result["managed"] and not result["managed_hold"]
    assert result["refresh"]["hold"] == "" and result["release"] == {"requested": True, "released": True}


def test_an_admins_own_hold_is_never_released(snapd, monkeypatch, tmp_path):
    snapd.responses["/v2/system-info"] = dict(SYSTEM_INFO, refresh=dict(SYSTEM_INFO["refresh"],
                                                                        hold="2316-01-01T00:00:00Z"))
    monkeypatch.setattr(pkgops, "SNAP_HOLD_MARKER", str(tmp_path / "no-marker"))
    calls = []
    monkeypatch.setattr(pkgops, "snap_cli", lambda args, log=None: calls.append(args) or (0, ""))
    result = pkgops.snap_scan(_quiet, release_snaps=True)
    assert calls == []
    assert result["refresh"]["hold"] == "2316-01-01T00:00:00Z"
    # Nothing of ours to release: report done so the pending flag clears,
    # without unholding the admin's hold.
    assert result["release"] == {"requested": True, "released": True}


def test_a_failed_release_keeps_the_marker_and_reports_failure(snapd, monkeypatch, tmp_path):
    marker = tmp_path / "snap-hold"
    marker.write_text("FleetWright hold\n")
    monkeypatch.setattr(pkgops, "SNAP_HOLD_MARKER", str(marker))
    def fail(_args, _log=None):
        raise pkgops.OpError("snapd busy")
    monkeypatch.setattr(pkgops, "snap_cli", fail)
    result = pkgops.snap_scan(_quiet, release_snaps=True)
    assert marker.exists() and "couldn't release" in result["error"]
    assert result["release"]["released"] is False


def test_hosts_without_snapd_are_quiet(tmp_path, monkeypatch):
    monkeypatch.setattr(pkgops, "SNAPD_SOCKET", str(tmp_path / "missing.socket"))
    result = pkgops.snap_scan(_quiet, manage_snaps=True)
    assert result == {"present": False, "pending": [], "held": [], "refresh": {}, "unowned_hold": False,
                      "release": {"requested": False, "released": False}, "managed": True}


def test_scan_puts_snaps_in_the_result_without_losing_package_updates(snapd, monkeypatch):
    monkeypatch.setattr(pkgops, "family", lambda: "apt")
    monkeypatch.setattr(pkgops, "apt_scan", lambda log, refresh: ([
        {"name": "curl", "arch": "amd64", "current": "1", "available": "2", "source": "apt",
         "is_security": True, "is_kernel": False, "kind": "bugfix"}], []))
    monkeypatch.setattr(pkgops, "apt_reboot_required", lambda: False)
    monkeypatch.setattr(pkgops, "apt_holds", lambda: [])
    monkeypatch.setattr(pkgops, "auto_updates", lambda fam: [])
    monkeypatch.setattr(pkgops, "facts", lambda: {})
    result = pkgops.op_scan(_quiet)
    assert [(p["name"], p["source"]) for p in result["pending"]] == [
        ("curl", "apt"), ("certbot", "snap"), ("core22", "snap"), ("lxd", "snap")]
    assert result["pending_count"] == 4 and result["security_count"] == 1
    assert result["reboot_required"] is False     # a pending core snap is not a reboot
    assert result["snapd"]["present"] and result["snapd"]["refresh"]["timer"] == "daily"


def test_select_snaps_as_a_kind_and_pin_by_revision():
    pending = [_snap(), {"name": "curl", "arch": "amd64", "current": "1", "available": "2",
                         "source": "apt", "is_security": False, "is_kernel": False,
                         "kind": "bugfix"}]
    chosen, _ = pkgops.select(pending, {"mode": "kinds", "kinds": ["snaps"]})
    assert [p["name"] for p in chosen] == ["lxd"]
    chosen, _ = pkgops.select(pending, {"mode": "kinds", "kinds": ["bugfix"]})
    assert [p["name"] for p in chosen] == ["curl"]
    chosen, _ = pkgops.select(pending, {"mode": "packages",
                                        "packages": [{"name": "lxd", "arch": "", "version": "101"}]})
    assert [p["name"] for p in chosen] == ["lxd"]
    chosen, _ = pkgops.select(pending, {"mode": "packages",
                                        "packages": [{"name": "lxd", "arch": "", "version": "100"}]})
    assert chosen == []


def test_install_everything_skips_snaps_when_snap_management_is_off():
    chosen, skipped = pkgops.select([_snap()], {"mode": "all", "manage_snaps": False})
    assert chosen == []
    assert skipped[0]["why"] == "snap management is off"


def test_select_refuses_an_odd_snap_revision():
    with pytest.raises(pkgops.OpError, match="odd snap name or revision"):
        pkgops.select([_snap(available="--revision=9")], {"mode": "all"})


def test_install_refreshes_one_snap_at_a_time_and_names_restarted_services(monkeypatch):
    calls, lines = [], []
    monkeypatch.setattr(pkgops, "snap_cli", lambda args, log=None: calls.append(args) or (0, ""))
    pkgops.snap_install([_snap()], lines.append)
    assert calls == [["refresh", "lxd", "--revision=101"]]
    assert "lxd.daemon" in "".join(lines)


def _fake_apply(monkeypatch, snap):
    """Only the scan/install parts of an apply: no package manager or snapd needed."""
    scans = []
    installs = []
    revision_calls = [0]

    def revisions():
        i = revision_calls[0]
        revision_calls[0] += 1
        return {snap["name"]: snap["current"] if i % 2 == 0 else snap["available"]}
    monkeypatch.setattr(pkgops, "family", lambda: "apt")
    monkeypatch.setattr(pkgops, "apt_scan", lambda log, refresh: ([], []))
    monkeypatch.setattr(pkgops, "apt_reboot_required", lambda: False)
    monkeypatch.setattr(pkgops, "apt_holds", lambda: [])
    monkeypatch.setattr(pkgops, "auto_updates", lambda fam: [])
    monkeypatch.setattr(pkgops, "facts", lambda: {})
    monkeypatch.setattr(pkgops, "snap_revisions", revisions)
    monkeypatch.setattr(pkgops, "snap_install", lambda chosen, log: installs.append(chosen))
    monkeypatch.setattr(pkgops, "snap_scan",
                        lambda log, **kw: scans.append(kw.get("manage_snaps")) or
                        {"present": True, "pending": [snap], "held": [], "refresh": {},
                         "managed": kw.get("manage_snaps", False)})
    return installs, scans


def test_apply_refreshes_a_snap_and_records_the_revision_change(monkeypatch):
    installs, scans = _fake_apply(monkeypatch, _snap())
    result = pkgops.op_apply({"mode": "kinds", "kinds": ["snaps"], "manage_snaps": True}, _quiet)
    assert installs and installs[0][0]["name"] == "lxd"
    assert scans == [True, True]
    assert result["changes"] == [{"name": "lxd", "from": "100", "to": "101", "source": "snap"}]
    assert result["planned"] == 1 and not result["reboot_required"]


def test_a_core_snap_refresh_does_not_mark_the_host_as_needing_a_reboot(monkeypatch):
    _fake_apply(monkeypatch, _snap("core22", "1500", "1501", "os"))
    result = pkgops.op_apply({"mode": "kinds", "kinds": ["snaps"]}, _quiet)
    assert result["reboot_required"] is False


def test_a_kernel_snap_refresh_marks_the_host_as_needing_a_reboot(monkeypatch):
    _fake_apply(monkeypatch, _snap("pc-kernel", "1500", "1501", "kernel"))
    result = pkgops.op_apply({"mode": "kinds", "kinds": ["snaps"]}, _quiet)
    assert result["reboot_required"] is True


class _Cursor:
    def __init__(self, rows):
        self.rows = rows

    async def fetchall(self):
        return self.rows


class FakeDB:
    """The queries record_scan / record_changes make, captured in memory."""

    def __init__(self):
        self.statements = []
        self.inserts = []

    async def fetch(self, *_args):
        return []

    async def fetchval(self, *_args):
        return "web1"

    @asynccontextmanager
    async def transaction(self):
        yield self

    @asynccontextmanager
    async def cursor(self):
        yield self

    async def execute(self, sql, *args):
        self.statements.append((sql, args))
        # psycopg's execute returns a cursor; the unowned-hold UPDATE reads its rows.
        if "unowned_hold_notified = TRUE" in sql:
            return _Cursor(await self.fetch(sql, *args))
        return 1

    async def executemany(self, sql, rows):
        self.inserts.append((sql, rows))

    async def notify(self, *_args):
        pass


def test_record_scan_stores_the_snap_source_channel_and_services(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(fleet, "db", fake)
    snapd = {"present": True, "managed": True, "refresh": {"timer": "daily"}, "held": []}
    asyncio.run(fleet.record_scan(7, {"pending": [_snap()], "pending_count": 1,
                                      "security_count": 0, "snapd": snapd}))
    row = fake.inserts[0][1][0]
    # #64 added source_pkg ahead of the snap columns.
    assert row[0:9] == (7, "lxd", "", "100", "101", "snap", "", "5.21/stable", ["lxd.daemon"])
    assert row[11] == "snaps"
    snapd_update = [(sql, args) for sql, args in fake.statements if "snapd" in sql]
    assert len(snapd_update) == 1 and snapd_update[0][1][0][0].obj == snapd
    assert snapd_update[0][1][0][1] == 7


def test_a_failed_snap_release_keeps_the_pending_flag(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(fleet, "db", fake)
    asyncio.run(fleet.record_scan(7, {"snapd": {"present": True,
                                                "release": {"requested": True, "released": False}}}))
    snapd_updates = [(sql, args) for sql, args in fake.statements if "snapd =" in sql]
    assert len(snapd_updates) == 1 and "snap_release_pending" not in snapd_updates[0][0]


def test_a_no_op_snap_release_clears_the_pending_flag(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(fleet, "db", fake)
    asyncio.run(fleet.record_scan(7, {"snapd": {"present": True,
                                                "release": {"requested": True, "released": True}}}))
    snapd_updates = [(sql, args) for sql, args in fake.statements if "snapd =" in sql]
    assert len(snapd_updates) == 1 and "snap_release_pending" in snapd_updates[0][0]


def test_scan_tasks_carry_both_one_shot_hold_flags(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(fleet, "db", fake)
    assert asyncio.run(fleet.queue_scan([7])) == 1
    sql = fake.statements[0][0]
    for flag in ("adopt_legacy_hold", "release_unowned_hold", "snap_legacy_adopt_pending",
                 "snap_unowned_release_pending"):
        assert flag in sql, f"{flag} missing from the scan task args"


def test_an_unowned_hold_is_reported_once_and_legacy_adoption_is_cleared(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(fleet, "db", fake)
    events = []
    notified = False

    async def fetch(sql, *args):
        nonlocal notified
        if "unowned_hold_notified = TRUE" in sql and not notified:
            notified = True
            return [{"name": "web1"}]
        return []

    async def emit(*args, **kwargs):
        events.append(args)

    fake.fetch = fetch
    monkeypatch.setattr(fleet.notify, "emit", emit)
    snapd = {"present": True, "unowned_hold": True, "legacy_hold_adoption_handled": True}
    result = {"snapd": snapd}
    asyncio.run(fleet.record_scan(7, result))
    assert len(events) == 1 and events[0][0] == "snapd.unowned_hold"
    assert "web1" in events[0][1] and "/hosts/7" in events[0][3]
    flagged = [(s, a) for s, a in fake.statements if "snap_legacy_adopt_pending" in s]
    assert len(flagged) == 1 and flagged[0][1] == ((7,),)

    # Later periodic scans must not repeat the same warning.
    asyncio.run(fleet.record_scan(7, result))
    assert len(events) == 1


def test_an_explicit_release_clears_its_pending_flag(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(fleet, "db", fake)
    asyncio.run(fleet.record_scan(7, {"snapd": {"present": True, "unowned_hold_released": True,
                                                "release": {"requested": True, "released": True}}}))
    cleared = [(s, a) for s, a in fake.statements if "snap_unowned_release_pending" in s]
    assert len(cleared) == 1 and cleared[0][1] == ((7,),)
    assert "unowned_hold_notified = FALSE" in cleared[0][0]


def test_record_changes_keeps_the_source_of_a_snap_refresh(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(fleet, "db", fake)
    asyncio.run(fleet.record_changes(3, 7, [{"name": "lxd", "from": "100", "to": "101",
                                             "source": "snap"}]))
    assert "source" in fake.inserts[0][0]
    assert fake.inserts[0][1][0] == (3, 7, "lxd", "100", "101", "snap")


class EditDB:
    def __init__(self):
        self.host = {"id": 1, "name": "web1", "mode": "ssh", "address": "10.0.0.1", "port": 22,
                     "credential_id": None, "group_id": None, "tags": [], "held": [],
                     "manage_snaps": False, "snap_release_pending": False}
        self.executed = []

    async def fetchone(self, *_args):
        return dict(self.host)

    async def execute(self, sql, *args):
        self.executed.append((sql, args))
        if "manage_snaps" in sql:
            self.host["manage_snaps"], self.host["snap_release_pending"] = bool(args[0]), bool(args[1])

    async def audit(self, *_args):
        pass


def test_switching_snap_management_on_and_off_queues_a_scan(monkeypatch):
    db = EditDB()
    queued = []

    async def queue_scan(ids):
        queued.append(list(ids))

    monkeypatch.setattr(actions.hosts.db, "fetchone", db.fetchone)
    monkeypatch.setattr(actions.hosts.db, "execute", db.execute)
    monkeypatch.setattr(actions.hosts.db, "audit", db.audit)
    monkeypatch.setattr(fleet, "queue_scan", queue_scan)
    who = Principal(1, "Vic", "operator")
    asyncio.run(actions.hosts.edit(who, 1, manage_snaps=True))
    assert db.host["manage_snaps"] is True and not db.host["snap_release_pending"]
    assert queued == [[1]]
    asyncio.run(actions.hosts.edit(who, 1, manage_snaps=True))
    assert queued == [[1]]                                   # no repeat
    asyncio.run(actions.hosts.edit(who, 1, manage_snaps=False))
    assert db.host["manage_snaps"] is False and db.host["snap_release_pending"] is True
    assert queued == [[1], [1]]


def test_an_operator_release_queues_a_scan_only_for_a_reported_hold(monkeypatch):
    db = EditDB()
    db.host["snapd"] = {"present": True, "unowned_hold": True}
    queued = []

    async def queue_scan(ids):
        queued.append(list(ids))

    monkeypatch.setattr(actions.hosts.db, "fetchone", db.fetchone)
    monkeypatch.setattr(actions.hosts.db, "execute", db.execute)
    monkeypatch.setattr(actions.hosts.db, "audit", db.audit)
    monkeypatch.setattr(fleet, "queue_scan", queue_scan)
    who = Principal(1, "Vic", "operator")
    asyncio.run(actions.hosts.edit(who, 1, release_unowned_hold=True))
    assert queued == [[1]]
    assert any("snap_unowned_release_pending = TRUE" in sql for sql, _ in db.executed)

    db.host["snapd"] = {"present": True, "managed": True}   # a stale page click
    asyncio.run(actions.hosts.edit(who, 1, release_unowned_hold=True))
    assert queued == [[1]]


def test_install_everything_preview_ignores_snaps_on_unmanaged_hosts():
    where, args = actions.schedules.selection_sql({"mode": "all"}, False)
    assert "(p.source <> 'snap' OR h.manage_snaps)" in where
    assert "manage_snaps" in where and not args


def test_snaps_are_a_selectable_policy_kind():
    assert "snaps" in fleet.KINDS and fleet.KIND_LABELS["snaps"] == "Snaps"
    where, args = actions.schedules.selection_sql({"mode": "kinds", "kinds": ["snaps"]}, False)
    assert "p.source = 'snap'" in where and not args
    assert fleet.describe_selection({"mode": "kinds", "kinds": ["snaps"]}) == "Snaps"


def _request():
    return Request({"type": "http", "method": "GET", "path": "/hosts/1", "query_string": b"",
                    "headers": [], "scheme": "http", "server": ("testserver", 80)})


def _host_page(pending, h_extra, role="viewer"):
    h = dict(id=1, name="web1", address="10.0.0.1", port=22, mode="ssh", group_id=None,
             group_name=None, tags=[], os_pretty="Ubuntu 24.04", kernel=None, key_user="root",
             key_name="key", credential_id=None, ssh_host_key=None, held=[], auto_updates=[],
             created_at=None, booted_at=None, last_scan_at=datetime(2026, 11, 29, 8, tzinfo=timezone.utc),
             reboot_required=False, pending_count=1, security_count=0, os_holds=[],
             manage_snaps=True, snapd={"present": True, "managed": True, "refresh": {"timer": "daily"},
                                       "held": ["certbot"]})
    h.update(h_extra)
    return webcommon.templates.env.get_template("host.html").render(
        request=_request(), current_user={"id": 1, "name": "Vic", "role": role},
        csrf="", flashes=[], h=h, server_agent={"bundle": "abc", "version": "0.3.2"},
        twins=[], pending=pending, counts={"all": 1, "security": 0, "kernel": 0, "snaps": 1, "held": 0},
        kind="all", new_pkgs=0, history=[],
        changes=[{"at": h["last_scan_at"], "name": "lxd", "from_version": "100",
                  "to_version": "101", "source": "snap"}],
        active_task=None, policies=[], groups=[], keys=[])


def test_host_page_shows_snap_channel_revision_and_management():
    html = _host_page([_snap()], {}, role="operator")
    assert "Snap" in html and "5.21/stable" in html and "lxd.daemon" in html
    assert "FleetWright manages snaps" in html and "checked" in html
    assert "held by FleetWright" in html and "certbot" in html
    assert "Snaps" in html                    # the filter chip
    assert '<td class="sub mono">snap</td>' in html


def test_host_page_without_snapd_says_so():
    html = _host_page([], {"snapd": {"present": False}})
    assert "not installed" in html


def test_host_page_shows_an_unowned_hold_with_an_explicit_release():
    snapd = {"present": True, "managed": True, "unowned_hold": True,
             "refresh": {"timer": "daily"}}
    html = _host_page([], {"snapd": snapd}, role="operator")
    assert "held by someone else" in html
    assert "release_unowned_hold" in html and "Release hold" in html
    assert 'name="manage_snaps" value="1"' in html     # releasing doesn't toggle management
    viewer = _host_page([], {"snapd": snapd}, role="viewer")
    assert "held by someone else" in viewer and "Release hold" not in viewer


def test_agent_learns_the_servers_snap_setting_from_a_scan_task(monkeypatch):
    sys.modules.setdefault("pkgops", pkgops)
    spec = importlib.util.spec_from_file_location("fleetwright_agent", gateway.AGENT_FILES["fleetwright_agent.py"])
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    calls = []
    monkeypatch.setattr(pkgops, "op_scan", lambda log, **kw: calls.append(kw) or {"ok": True})

    conn = agent.Agent.__new__(agent.Agent)
    conn.busy = asyncio.Lock()
    conn.manage_snaps = True
    conn.ws = None

    async def send(_msg):
        pass

    conn.send = send
    asyncio.run(conn.run_op(1, "scan", {"manage_snaps": False, "release_snaps": True}))
    assert calls == [{"manage_snaps": False, "release_snaps": True,
                      "adopt_legacy_hold": False, "release_unowned_hold": False}]
    assert conn.manage_snaps is False     # its own later scans must not re-hold
    asyncio.run(conn.run_op(2, "scan", {"manage_snaps": True, "adopt_legacy_hold": True,
                                        "release_unowned_hold": True}))
    assert calls[-1]["adopt_legacy_hold"] and calls[-1]["release_unowned_hold"]


def test_agentless_scan_cli_forwards_all_four_snap_args(monkeypatch, capsys):
    """The SSH path runs `pkgops.py scan '{...}'`; it must match the agent's four args."""
    seen = {}

    def fake_scan(**kwargs):
        seen.update(kwargs)
        return {"ok": True}

    monkeypatch.setattr(pkgops, "op_scan", fake_scan)
    args = {"manage_snaps": True, "release_snaps": True, "adopt_legacy_hold": True,
            "release_unowned_hold": True}
    assert pkgops.main(["scan", json.dumps(args)]) == 0
    assert seen == args
    result = json.loads(capsys.readouterr().out.strip().removeprefix(pkgops.RESULT_PREFIX))
    assert result["ok"] is True
