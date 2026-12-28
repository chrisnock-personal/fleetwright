"""The compliance report (#94): one status per host, and a CSV a spreadsheet can't run."""

import csv
import io
from datetime import datetime, timedelta, timezone

from fleetwright.actions import compliance

NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
SCANNED = NOW - timedelta(hours=1)


def ago(days):
    return NOW - timedelta(days=days)


def test_never_scanned_or_long_ago_is_unknown_not_patched():
    assert compliance.classify(None, [], [], 30, NOW) == ("unknown", 0)
    old = NOW - compliance.stale_after() - timedelta(minutes=1)
    assert compliance.classify(old, [], [], 30, NOW) == ("unknown", 0)
    assert compliance.classify(SCANNED, [], [], 30, NOW) == ("patched", 0)


def test_overdue_starts_after_the_limit():
    assert compliance.classify(SCANNED, [], [("openssl", ago(30))], 30, NOW) == ("due", 0)
    assert compliance.classify(SCANNED, [], [("openssl", ago(39))], 30, NOW) == ("overdue", 9)


def test_held_is_held_but_does_not_hide_another_overdue_update():
    held = [("nginx", ago(90))]
    assert compliance.classify(SCANNED, ["nginx*"], held, 30, NOW) == ("held", 0)
    assert compliance.classify(SCANNED, ["nginx*"], held + [("openssl", ago(31))], 30, NOW) == ("overdue", 1)


def test_csv_defuses_formulas_and_says_nothing_about_an_unknown_hosts_counts():
    row = {"host": "=cmd()", "group": "@web", "status": "patched", "days_overdue": 0, "last_scan_at": SCANNED,
           "pending_count": 2, "security_count": 0, "held_packages": ["+pkg", "nginx"], "last_patched_at": None}
    unknown = {**row, "host": "db-02", "status": "unknown", "last_scan_at": None}
    lines = list(csv.DictReader(io.StringIO(compliance.to_csv({"hosts": [row, unknown]}))))
    assert lines[0]["Host"] == "'=cmd()" and lines[0]["Group"] == "'@web"
    assert lines[0]["Held packages"] == "'+pkg, nginx" and lines[0]["Status"] == "Patched"
    assert lines[0]["Last scan (UTC)"] == "2026-12-28 11:00" and lines[0]["Last patched (UTC)"] == ""
    assert lines[1]["Status"] == "Unknown"
    assert lines[1]["Security updates"] == lines[1]["Pending updates"] == lines[1]["Held packages"] == ""
