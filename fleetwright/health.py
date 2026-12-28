"""
health.py
~~~~~~~~~
The check a group can ask for after patching (#92): an HTTP(S) URL that must
answer with a 2xx status before a host counts as done, and so before the next
batch starts.

The server makes the request, so agents need no update and agentless hosts work
the same. Only the status code is looked at; the body is never stored.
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

LineSink = Callable[[str], Awaitable[None]]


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
    return await db.fetchone("""SELECT h.name, h.address, g.id AS group_id, g.health_url,
                                       g.health_timeout, g.health_retries, g.health_stop
                                  FROM hosts h JOIN groups g ON g.id = h.group_id
                                 WHERE h.id = %s AND g.health_url <> ''""", host_id)


async def run(check: dict, line: LineSink) -> dict:
    """Try until it passes or the retries are used up. The result goes in the task's
    result as "health"."""
    try:
        url = target(check["health_url"], check["address"])
    except ValueError as e:
        url, ok, why, tries = None, False, str(e), 0
    else:
        tries = check["health_retries"] + 1
    for attempt in range(1, tries + 1):
        ok, why = await probe(url, check["health_timeout"])
        await line(f"{'✓' if ok else '✗'} health check {url}: {why} (try {attempt} of {tries})")
        if ok or attempt == tries:
            break
        await asyncio.sleep(RETRY_DELAY)
    if url is None:
        await line(f"✗ health check: {why}")
    return {"ok": ok, "detail": why, "stop": check["health_stop"], "group_id": check["group_id"]}


