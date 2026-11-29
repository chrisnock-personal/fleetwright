"""Ubuntu severities: dpkg ordering, Canonical's CVE data, and background filling."""

import asyncio

import pytest

from fleetwright import pkgops, ubuntu


def _cve(cve_id, priority, package, codename, status, version, notices=()):
    return {"id": cve_id, "priority": priority, "notices_ids": list(notices),
            "packages": [{"name": package, "statuses": [
                {"release_codename": codename, "status": status, "description": version}]}]}


def _payload(*cves):
    return {"cves": list(cves)}


def _pending(name, source_pkg, available, current):
    return {"name": name, "arch": "amd64", "source_pkg": source_pkg, "available": available,
            "current": current, "severity": None, "advisory": None}


class FakeDB:
    """Only the three queries fill_for_host() makes."""

    def __init__(self, host, pending):
        self.host, self.pending, self.updates = host, pending, []

    async def fetchone(self, sql, *args):
        return self.host

    async def fetch(self, sql, *args):
        return self.pending

    async def execute(self, sql, *args):
        self.updates.append(args)
        severity, advisory, host_id, name, arch, current, available = args
        for p in self.pending:
            if (p["name"], p["arch"], p["current"], p["available"]) == (name, arch, current, available):
                p["severity"], p["advisory"] = severity, advisory
        return 1


@pytest.fixture(autouse=True)
def _empty_cache():
    ubuntu._cache.clear()
    ubuntu._cve_cache.clear()
    yield
    ubuntu._cache.clear()
    ubuntu._cve_cache.clear()


def test_compare_versions_matches_dpkg():
    assert ubuntu.compare_versions("1.0", "1.0") == 0
    assert ubuntu.compare_versions("1.0", "1.1") == -1
    assert ubuntu.compare_versions("1.1", "1.0") == 1
    assert ubuntu.compare_versions("1.0~rc1", "1.0") == -1      # a pre-release sorts first
    assert ubuntu.compare_versions("2.4.58-1ubuntu8.20", "2.4.58-1ubuntu8.19") == 1
    assert ubuntu.compare_versions("1:1.0", "2.0") == 1          # the epoch wins
    assert ubuntu.compare_versions("1.0-1", "1.0-1ubuntu1") == -1


def test_codename_from_version_or_the_scan():
    assert ubuntu.codename("24.04") == "noble"
    assert ubuntu.codename("22.04") == "jammy"
    assert ubuntu.codename("99.99") is None
    assert ubuntu.codename("99.99", "noble") == "noble"          # what the host reported wins


def test_severity_is_the_worst_cve_this_update_fixes():
    payload = _payload(
        _cve("CVE-1", "high", "openssl", "noble", "released", "3.0.13-0ubuntu3.6", ["USN-1-1"]),
        _cve("CVE-2", "critical", "openssl", "noble", "released", "3.0.13-0ubuntu3.9", ["USN-2-1"]),
        _cve("CVE-3", "critical", "openssl", "jammy", "released", "3.0.13-0ubuntu3.1", ["USN-3-1"]),
        _cve("CVE-4", "critical", "libssl3t64", "noble", "released", "3.0.13-0ubuntu3.1", ["USN-4-1"]),
    )
    # 3.6 fixes CVE-1 but not CVE-2; the jammy and binary-name entries don't count.
    assert ubuntu.severity_for(payload, "openssl", "noble", "3.0.13-0ubuntu3.5",
                               "3.0.13-0ubuntu3.6") == ("important", "USN-1-1")
    assert ubuntu.severity_for(payload, "openssl", "noble", "3.0.13-0ubuntu3.5",
                               "3.0.13-0ubuntu3.9") == ("critical", "USN-2-1")
    # An old fix already in the installed version doesn't make a later update critical.
    assert ubuntu.severity_for(payload, "openssl", "noble", "3.0.13-0ubuntu3.9",
                               "3.0.13-0ubuntu3.9") == (None, None)


def test_severity_ignores_cves_without_a_released_fix():
    payload = _payload(
        _cve("CVE-1", "critical", "openssl", "noble", "needs-triage", "", []),
        _cve("CVE-2", "critical", "openssl", "noble", "needed", "", []),
        _cve("CVE-3", "critical", "openssl", "noble", "released", "not a version", []),
    )
    assert ubuntu.severity_for(payload, "openssl", "noble", "3.0.13-0ubuntu3.5",
                               "3.0.13-0ubuntu3.6") == (None, None)


def test_severity_maps_negligible_to_low():
    payload = _payload(_cve("CVE-1", "negligible", "curl", "noble", "released", "8.5.0-2ubuntu10.6"))
    assert ubuntu.severity_for(payload, "curl", "noble", "8.5.0-2ubuntu10.5",
                               "8.5.0-2ubuntu10.6") == ("low", "CVE-1")


def test_fill_for_host_updates_the_pending_rows(monkeypatch):
    calls = []

    def fetch(url):
        calls.append(url)
        assert "limit=20" in url and "package=openssl" in url and "version=noble" in url
        return _payload(_cve("CVE-1", "critical", "openssl", "noble", "released",
                             "3.0.13-0ubuntu3.6", ["USN-9-1"]))

    pending = [_pending("libssl3t64", "openssl", "3.0.13-0ubuntu3.6", "3.0.13-0ubuntu3.5")]
    fake = FakeDB({"pkg_family": "apt", "os_version": "24.04", "os_codename": "noble"}, pending)
    monkeypatch.setattr(ubuntu, "db", fake)
    assert asyncio.run(ubuntu.fill_for_host(7, fetch)) == 1
    assert pending[0]["severity"] == "critical"
    assert pending[0]["advisory"] == "USN-9-1"
    assert len(fake.updates) == 1
    assert len(calls) == 1


def test_fill_for_host_skips_other_families(monkeypatch):
    def fetch(url):
        raise AssertionError("no feed lookup for a dnf host")

    monkeypatch.setattr(ubuntu, "db", FakeDB(
        {"pkg_family": "dnf", "os_version": "41", "os_codename": None}, []))
    assert asyncio.run(ubuntu.fill_for_host(7, fetch)) == 0


def test_fill_caches_a_lookup(monkeypatch):
    calls = []

    def fetch(url):
        calls.append(url)
        return _payload(_cve("CVE-1", "high", "openssl", "noble", "released",
                             "3.0.13-0ubuntu3.6", ["USN-9-1"]))

    host = {"pkg_family": "apt", "os_version": "24.04", "os_codename": "noble"}
    first = FakeDB(host, [_pending("libssl3t64", "openssl", "3.0.13-0ubuntu3.6", "3.0.13-0ubuntu3.5")])
    second = FakeDB(host, [_pending("libssl3t64", "openssl", "3.0.13-0ubuntu3.6", "3.0.13-0ubuntu3.5")])
    monkeypatch.setattr(ubuntu, "db", first)
    asyncio.run(ubuntu.fill_for_host(7, fetch))
    monkeypatch.setattr(ubuntu, "db", second)
    asyncio.run(ubuntu.fill_for_host(7, fetch))
    assert len(calls) == 1
    assert second.pending[0]["severity"] == "important"


def test_fill_survives_an_unreachable_feed(monkeypatch):
    def fetch(url):
        raise OSError("no route to host")

    pending = [_pending("libssl3t64", "openssl", "3.0.13-0ubuntu3.6", "3.0.13-0ubuntu3.5")]
    monkeypatch.setattr(ubuntu, "db", FakeDB(
        {"pkg_family": "apt", "os_version": "24.04", "os_codename": "noble"}, pending))
    assert asyncio.run(ubuntu.fill_for_host(7, fetch)) == 0
    assert pending[0]["severity"] is None


def test_fetch_cves_pages_until_a_short_page():
    pages = []

    def fetch(url):
        pages.append(url)
        if "offset=0" in url:
            return {"cves": [{"id": f"CVE-{i}"} for i in range(ubuntu.PAGE_SIZE)]}
        return {"cves": [{"id": "CVE-last"}]}

    cves = ubuntu.fetch_cves("openssl", "noble", fetch)
    assert len(cves) == ubuntu.PAGE_SIZE + 1
    assert len(pages) == 2


def test_apt_source_packages_reads_dpkg_query(monkeypatch):
    monkeypatch.setattr(pkgops, "run",
                        lambda *a, **k: (0, "libssl3t64\topenssl\ncurl\t\nliblzma5\txz-utils\n"))
    assert pkgops.apt_source_packages(["libssl3t64", "curl", "apt"]) == {
        "libssl3t64": "openssl", "curl": "curl"}
    assert pkgops.apt_source_packages([]) == {}


def test_parse_apt_simulation_leaves_source_package_for_the_scan():
    pending = pkgops.parse_apt_simulation(
        "Inst openssl [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-security [amd64])")
    assert pending[0]["source_pkg"] == ""
    assert pending[0]["is_security"]
