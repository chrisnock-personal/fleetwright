"""The fleet compliance report (#94): who is patched, held and overdue, for auditors.

One status per host, the first that applies:

    unknown   never scanned, or the last good scan is too old to say anything
    overdue   a security update that isn't held has waited more than ``days`` days
    held      a security update is waiting, but its package is held
    due       a security update is waiting, within the limit
    patched   no security update is waiting
"""

from __future__ import annotations

import csv
import fnmatch
import io
import math
from datetime import datetime, timedelta, timezone

from .. import config, db
from .core import Principal, action

DAYS_CHOICES = (7, 14, 30, 90)
DEFAULT_DAYS = 30
STATUSES = {"overdue": "Overdue", "unknown": "Unknown", "held": "Held", "due": "Due", "patched": "Patched"}
CSV_COLUMNS = (("host", "Host"), ("group", "Group"), ("status", "Status"), ("days_overdue", "Days overdue"),
               ("last_scan_at", "Last scan (UTC)"), ("pending_count", "Pending updates"),
               ("security_count", "Security updates"), ("held_packages", "Held packages"),
               ("last_patched_at", "Last patched (UTC)"))


def stale_after() -> timedelta:
    """How old a scan may be: two missed scan rounds, and never less than a day."""
    return timedelta(minutes=max(2 * config.SCAN_INTERVAL_MIN, 24 * 60))


def classify(last_scan_at, patterns, security, days: int, now: datetime) -> tuple[str, int]:
    """(status, days past the limit). security: [(package, waiting since)]."""
    if last_scan_at is None or now - last_scan_at > stale_after():
        return "unknown", 0
    held = [any(fnmatch.fnmatchcase(name, p) for p in patterns) for name, _ in security]
    waiting = [since for (_, since), h in zip(security, held) if not h and since]
    if waiting:
        over = now - min(waiting) - timedelta(days=days)
        if over > timedelta(0):
            return "overdue", math.ceil(over / timedelta(days=1))
    if any(held):
        return "held", 0
    return ("due" if security else "patched"), 0


@action("compliance.report", "viewer")
async def report(who: Principal, *, group: str = "", days: int = DEFAULT_DAYS) -> dict:
    """Every host as patched, held, due, overdue or unknown, for auditors (group: id or 'none')."""
    days = days if days in DAYS_CHOICES else DEFAULT_DAYS
    where, args = "TRUE", []
    if group == "none":
        where = "h.group_id IS NULL"
    elif str(group).isdigit():
        where, args = "h.group_id = %s", [int(group)]
    else:
        group = ""
    hosts = await db.fetch(
        f"""SELECT h.id, h.name, g.name AS group_name, h.held, h.os_holds, h.last_scan_at,
                   (SELECT MAX(c.at) FROM package_changes c WHERE c.host_id = h.id) AS last_patched_at
              FROM hosts h LEFT JOIN groups g ON g.id = h.group_id WHERE {where} ORDER BY h.name""", *args)
    pending: dict[int, list] = {}
    for p in await db.fetch(
            f"""SELECT p.host_id, p.name, p.is_security, p.security_since, p.first_seen_at
                  FROM pending_updates p JOIN hosts h ON h.id = p.host_id
                 WHERE p.current IS NOT NULL AND {where} ORDER BY p.name""", *args):
        pending.setdefault(p["host_id"], []).append(p)
    now = datetime.now(timezone.utc)
    rows = []
    for h in hosts:
        mine = pending.get(h["id"], [])
        # FleetWright's own "never install" patterns and the holds set on the host itself.
        patterns = list(h["held"] or []) + list(h["os_holds"] or [])
        security = [(p["name"], p["security_since"] or p["first_seen_at"]) for p in mine if p["is_security"]]
        status, over = classify(h["last_scan_at"], patterns, security, days, now)
        rows.append({
            "id": h["id"], "host": h["name"], "group": h["group_name"] or "", "status": status,
            "days_overdue": over, "last_scan_at": h["last_scan_at"], "pending_count": len(mine),
            "security_count": len(security),
            "held_packages": sorted({p["name"] for p in mine
                                     if any(fnmatch.fnmatchcase(p["name"], pat) for pat in patterns)}),
            "last_patched_at": h["last_patched_at"]})
    order = list(STATUSES)
    rows.sort(key=lambda r: (order.index(r["status"]), -r["days_overdue"], r["host"]))
    counts = {s: sum(r["status"] == s for r in rows) for s in STATUSES}
    return {"hosts": rows, "counts": counts, "total": len(rows), "days": days, "group": group,
            "scan_max_age_hours": int(stale_after() / timedelta(hours=1)), "generated_at": now}


def _cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
    if isinstance(value, list):
        value = ", ".join(value)
    text = str(value)
    # Host, group and package names come from people and machines: a spreadsheet must
    # not run one as a formula.
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) else text


def to_csv(data: dict) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow([title for _, title in CSV_COLUMNS])
    for r in data["hosts"]:
        r = {**r, "status": STATUSES[r["status"]]}
        # What an unknown host's last scan said is not a statement about it now.
        if r["status"] == STATUSES["unknown"]:
            r.update(pending_count=None, security_count=None, held_packages=None)
        w.writerow([_cell(r[key]) for key, _ in CSV_COLUMNS])
    return out.getvalue()
