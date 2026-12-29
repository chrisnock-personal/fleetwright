"""
health.py
~~~~~~~~~
The check a group can ask for after patching (#92): an HTTP(S) URL that must
answer with a 2xx status, and/or a service that must be running on the host,
before a host counts as done, and so before the next batch starts.

The URL is requested by the server, so agents need no update for it. The service
is asked of each host (through its agent or over SSH). Only the status code is
looked at; the body is never stored.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import urllib.error
import urllib.request
from typing import Awaitable, Callable, Optional
from urllib.parse import urlsplit

from . import db

CHECKING = "health check"       # tasks.detail while a check is under way
RETRY_DELAY = 10                # seconds between attempts: services take a while to start
MAX_TIMEOUT = 120
MAX_RETRIES = 20
# Seconds after which a check can no longer be running (its process went away).
LONGEST = (MAX_RETRIES + 1) * (MAX_TIMEOUT + RETRY_DELAY) + 300
_HOSTNAME = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})")

SERVICE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")

LineSink = Callable[[str], Awaitable[None]]
# Asks the host whether one service is running: (ok, detail).
ServiceProbe = Callable[[str, int], Awaitable[tuple[bool, str]]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None             # a redirect (often to a login page) is not healthy


_opener = urllib.request.build_opener(_NoRedirect)


def url_problem(url: str) -> Optional[str]:
    """Why this can't be used as a check URL, or None."""
    if len(url) > 500 or any(c.isspace() or not c.isprintable() for c in url):
        return "Give one web address, without spaces, of 500 characters at most."
    try:
        parts = urlsplit(url.replace("{host}", "host.invalid"))
        parts.port  # noqa: B018 - raises on a bad port
    except ValueError:
        return "That web address can't be read."
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "The address must start with http:// or https://."
    if parts.username or parts.password:
        return "Don't put a user name or password in the address: it is shown to admins and in run logs."
    return None


def service_problem(name: str) -> Optional[str]:
    """Why this can't be used as a service name, or None. The name is passed to the
    host as one argument, never through a shell, and checked here as well."""
    if name and not SERVICE_NAME.fullmatch(name):
        return ("Service name: letters, digits, dots, dashes and underscores only, "
                "not starting with a dash or a dot.")
    return None


def target(url: str, address: Optional[str]) -> str:
    """The URL for one host: {host} becomes its address. An agent reports its own
    address, so anything but a plain IP address or host name is refused."""
    if "{host}" not in url:
        return url
    address = (address or "").strip()
    try:
        ip = ipaddress.ip_address(address)
        safe = f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        if not _HOSTNAME.fullmatch(address):
            raise ValueError("the host has no usable address for {host}") from None
        safe = address
    return url.replace("{host}", safe)


def _get(url: str, timeout: int) -> tuple[bool, str]:
    try:
        parts = urlsplit(url)
        # Link-local addresses are where cloud machines serve their credentials.
        for info in socket.getaddrinfo(parts.hostname, parts.port or 80, type=socket.SOCK_STREAM):
            if ipaddress.ip_address(info[4][0].split("%")[0]).is_link_local:
                return False, "link-local addresses aren't checked"
        with _opener.open(urllib.request.Request(url, headers={"User-Agent": "FleetWright"}),
                          timeout=timeout) as r:
            return 200 <= r.status < 300, f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        e.close()
        return False, f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001 - every failure is a failed check
        reason = getattr(e, "reason", e)
        if isinstance(reason, TimeoutError):
            return False, f"no answer within {timeout} s"
        return False, f"can't connect: {reason}"[:200]


async def probe(url: str, timeout: int) -> tuple[bool, str]:
    """One attempt. The timeout covers the whole of it, not only each read."""
    try:
        return await asyncio.wait_for(asyncio.to_thread(_get, url, timeout), timeout + 1)
    except asyncio.TimeoutError:
        return False, f"no answer within {timeout} s"


async def for_host(host_id: int) -> Optional[dict]:
    """The check that applies to this host, or None."""
    return await db.fetchone("""SELECT h.name, h.address, g.id AS group_id, g.health_url, g.health_service,
                                       g.health_timeout, g.health_retries, g.health_stop
                                  FROM hosts h JOIN groups g ON g.id = h.group_id
                                 WHERE h.id = %s AND (g.health_url <> '' OR g.health_service <> '')""", host_id)


async def _attempt(check: dict, url: Optional[str], url_error: Optional[str],
                   service_probe: Optional[ServiceProbe]) -> list[tuple[str, bool, str]]:
    """One try at every part that is set: (label, ok, detail) for each."""
    results = []
    if url_error:
        results.append(("URL", False, url_error))
    elif url:
        results.append((url, *(await probe(url, check["health_timeout"]))))
    service = check.get("health_service") or ""
    if service:
        if service_probe is None:
            results.append((f"service {service}", False, "not checked"))
        else:
            results.append((f"service {service}", *(await service_probe(service, check["health_timeout"]))))
    return results


async def run(check: dict, line: LineSink, service_probe: Optional[ServiceProbe] = None) -> dict:
    """Try until it passes or the retries are used up. Every part that is set has to
    pass. The result goes in the task's result as "health"."""
    url, url_error = None, None
    if check["health_url"]:
        try:
            url = target(check["health_url"], check["address"])
        except ValueError as e:
            url_error = str(e)
    tries = 1 if url_error else check["health_retries"] + 1
    for attempt in range(1, tries + 1):
        results = await _attempt(check, url, url_error, service_probe)
        ok = all(passed for _, passed, _ in results)
        labeled = "; ".join(f"{label}: {detail}" for label, _, detail in results)
        # A URL check alone keeps its plain detail, as it always has.
        why = labeled if check.get("health_service") else results[0][2]
        await line(f"{'✓' if ok else '✗'} health check {labeled} (try {attempt} of {tries})")
        if ok or attempt == tries:
            break
        await asyncio.sleep(RETRY_DELAY)
    return {"ok": ok, "detail": why, "stop": check["health_stop"], "group_id": check["group_id"]}


