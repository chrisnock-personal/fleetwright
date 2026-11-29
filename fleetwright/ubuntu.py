"""Ubuntu security severities, from Canonical's public CVE API.

Fedora's advisories carry a severity (critical/important/moderate/low) that the
host reports with its scan; Ubuntu's package lists don't. The server fills it in
after a scan from https://ubuntu.com/security/cves.json, which gives, for each
CVE and release, Canonical's priority and, once a fix is out, the version that
fixes it. An update takes the worst priority among the CVEs fixed between the
installed version and the version being installed, so "critical only" means the
same thing on both families. Nothing here needs an Ubuntu Pro subscription.

The work happens on the server in a background task: one cache serves the whole
fleet, hosts behind a firewall still get severities, and a slow feed can't hold
up a scan or an agent's session. Updates the feed can't classify keep their old
empty severity; a minimum-severity selection counts them as it did before
(pkgops.select).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import db

log = logging.getLogger("fleetwright.ubuntu")

CVE_API = "https://ubuntu.com/security/cves.json"
PAGE_SIZE = 20          # the API rejects a larger limit with HTTP 422
MAX_PAGES = 5           # 100 CVEs for one source package; enough for a pending fix
TIMEOUT = 10            # seconds for one request
BUDGET = 60             # seconds for one host's lookups, then the rest stay empty
CACHE_TTL = 6 * 3600
CACHE_MAX = 4096

# Ubuntu's priorities, on FleetWright's Red Hat-style scale. "negligible" is
# still a security fix, so it counts as low rather than disappearing.
PRIORITY = {"critical": "critical", "high": "important", "medium": "moderate",
            "low": "low", "negligible": "low"}
SEVERITY_RANK = {"low": 1, "moderate": 2, "important": 3, "critical": 4}

# os_version -> release codename, for hosts whose scan predates os_codename.
CODENAMES = {
    "14.04": "trusty", "16.04": "xenial", "18.04": "bionic", "20.04": "focal",
    "22.04": "jammy", "24.04": "noble", "24.10": "oracular", "25.04": "plucky",
    "25.10": "questing", "26.04": "resolute", "26.10": "stonking",
}

_VERSION_RE = re.compile(r"^[0-9][A-Za-z0-9.+~:-]*$")

# (source package, codename, installed version, available version)
#   -> (fetched at, severity, advisory)
_cache: dict[tuple[str, str, str, str], tuple[float, str | None, str | None]] = {}
_cve_cache: dict[tuple[str, str], tuple[float, list[dict]]] = {}
_active: set[int] = set()
_rerun: set[int] = set()
_tasks: set[asyncio.Task] = set()
_LOOKUP_SEM: asyncio.Semaphore | None = None
def _lookup_sem() -> asyncio.Semaphore:
    global _LOOKUP_SEM
    if _LOOKUP_SEM is None:
        _LOOKUP_SEM = asyncio.Semaphore(4)
    return _LOOKUP_SEM



def codename(os_version: str | None, os_codename: str | None = None) -> str | None:
    """The Ubuntu release codename ("noble"), from the scan or the version."""
    if os_codename:
        return os_codename
    return CODENAMES.get((os_version or "").strip())


# ─── dpkg version comparison ────────────────────────────────────────────────
# The same ordering dpkg uses, to answer "does this update fix this CVE".

def _char_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _compare_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _char_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _char_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first = 0
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first:
                first = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return -1 if first < 0 else 1
    return 0


def _split_version(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        head, _, v = v.partition(":")
        epoch = int(head) if head.isdigit() else 0
    upstream, sep, revision = v.rpartition("-")
    return epoch, (upstream if sep else v), (revision if sep else "")


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1, as dpkg --compare-versions does (epoch:upstream-revision)."""
    ea, ua, ra = _split_version(a or "")
    eb, ub, rb = _split_version(b or "")
    if ea != eb:
        return -1 if ea < eb else 1
    return _compare_part(ua, ub) or _compare_part(ra, rb)


# ─── Reading Canonical's data ───────────────────────────────────────────────

def fixed_version(cve: dict, package: str, codename_: str) -> str | None:
    """The version in `codename_` that fixes this CVE in `package`, if released."""
    for pkg in cve.get("packages") or []:
        if pkg.get("name") != package:
            continue
        for st in pkg.get("statuses") or []:
            if st.get("release_codename") != codename_ or st.get("status") != "released":
                continue
            version = (st.get("description") or "").strip()
            if _VERSION_RE.match(version):
                return version
    return None


def severity_for(payload: dict, package: str, codename_: str, current: str | None,
                 version: str) -> tuple[str | None, str | None]:
    """The worst severity and an advisory among the CVEs this update fixes.

    Only fixes newer than the installed version count: an old critical CVE
    fixed years ago must not mark every later update critical.
    """
    best: str | None = None
    advisory: str | None = None
    for cve in payload.get("cves") or []:
        severity = PRIORITY.get((cve.get("priority") or "").lower())
        if not severity:
            continue
        fixed = fixed_version(cve, package, codename_)
        if not fixed or compare_versions(fixed, version) > 0:
            continue
        if current and compare_versions(fixed, current) <= 0:
            continue
        if best is None or SEVERITY_RANK[severity] > SEVERITY_RANK[best]:
            best = severity
            advisory = next(iter(cve.get("notices_ids") or []), None) or cve.get("id")
    return best, advisory


def _get_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "FleetWright (severity lookup)"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        return json.load(response)


def fetch_cves(package: str, codename_: str, fetch=_get_json) -> list[dict]:
    """CVEs Canonical lists for a source package in one release, newest first."""
    key = (package, codename_)
    hit = _cve_cache.get(key)
    if hit and time.monotonic() - hit[0] < CACHE_TTL:
        return list(hit[1])
    cves: list[dict] = []
    for page in range(MAX_PAGES):
        query = urllib.parse.urlencode({"package": package, "version": codename_,
                                        "limit": PAGE_SIZE, "offset": page * PAGE_SIZE})
        payload = fetch(f"{CVE_API}?{query}")
        chunk = payload.get("cves") or []
        cves += chunk
        if len(chunk) < PAGE_SIZE:
            break
    if len(_cve_cache) >= CACHE_MAX:
        _cve_cache.clear()
    _cve_cache[key] = (time.monotonic(), cves)
    return list(cves)


def lookup(package: str, codename_: str, current: str | None, version: str,
           fetch=_get_json) -> tuple[str | None, str | None]:
    """(severity, advisory) for installing `version` over `current`; cached."""
    key = (package, codename_, current or "", version)
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < CACHE_TTL:
        return hit[1], hit[2]
    payload = {"cves": fetch_cves(package, codename_, fetch)}
    severity, advisory = severity_for(payload, package, codename_, current, version)
    if len(_cache) >= CACHE_MAX:
        _cache.clear()
    _cache[key] = (time.monotonic(), severity, advisory)
    return severity, advisory


# ─── Filling in recorded scans ──────────────────────────────────────────────

def schedule_fill(host_id: int) -> None:
    """Start (or reuse) a background fill for one host's scan."""
    if host_id in _active:
        _rerun.add(host_id)
        return
    _active.add(host_id)

    async def run() -> None:
        try:
            await fill_for_host(host_id)
        except Exception:  # noqa: BLE001 - severity is enrichment, never a scan failure
            log.warning("Ubuntu severity fill failed for host %s", host_id, exc_info=True)
        finally:
            _active.discard(host_id)
            if host_id in _rerun:
                _rerun.discard(host_id)
                schedule_fill(host_id)

    task = asyncio.create_task(run(), name=f"fw-ubuntu-severity-{host_id}")
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


async def fill_for_host(host_id: int, fetch=_get_json) -> int:
    """Fill severities for one host's pending apt updates; return the count."""
    row = await db.fetchone("SELECT pkg_family, os_version, os_codename FROM hosts WHERE id = %s",
                            host_id)
    if not row or row["pkg_family"] != "apt":
        return 0
    release = codename(row["os_version"], row.get("os_codename"))
    if not release:
        return 0
    rows = await db.fetch(
        """SELECT name, arch, source_pkg, current, available FROM pending_updates
           WHERE host_id = %s AND is_security AND severity IS NULL AND current IS NOT NULL""",
        host_id)
    if not rows:
        return 0
    deadline = time.monotonic() + BUDGET
    filled = 0
    for r in rows:
        if time.monotonic() > deadline:
            log.info("stopped Ubuntu severity fill for host %s after %ss", host_id, BUDGET)
            break
        package = r.get("source_pkg") or r["name"]
        try:
            async with _lookup_sem():
                severity, advisory = await asyncio.to_thread(
                    lookup, package, release, r["current"], r["available"], fetch)
        except (OSError, ValueError) as e:
            log.info("couldn't read Ubuntu severities for %s: %s", package, e)
            continue
        if not severity:
            continue
        changed = await db.execute(
            """UPDATE pending_updates SET severity = %s, advisory = %s
               WHERE host_id = %s AND name = %s AND arch = %s AND current = %s
                 AND available = %s AND severity IS NULL""",
            severity, advisory, host_id, r["name"], r["arch"], r["current"], r["available"])
        filled += changed or 0
    return filled
