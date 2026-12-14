"""#78: a client can't pick its own address with X-Forwarded-For. Forwarded headers
count only from configured proxies, so the sign-in throttle keys on the real peer,
and one email's failures from every address together are limited too."""

import asyncio
from types import SimpleNamespace

import pytest
import uvicorn

from fleetwright import config, security, serve, web

PEER = "203.0.113.7"


def client_seen(options: dict, peer: str = PEER, forwarded: str = "1.2.3.4") -> str:
    """The client address the app sees under uvicorn's settings from serve.py."""
    seen = {}

    async def app(scope, receive, send):
        seen["client"] = scope["client"]
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    cfg = uvicorn.Config(app, **options)
    cfg.load()
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "scheme": "https", "path": "/login", "raw_path": b"/login", "query_string": b"",
             "root_path": "", "headers": [(b"host", b"fw"), (b"x-forwarded-for", forwarded.encode())],
             "client": (peer, 40000), "server": ("10.0.0.2", 8443)}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        pass

    asyncio.run(cfg.loaded_app(scope, receive, send))
    return seen["client"][0]


def test_defaults_trust_no_forwarded_header_with_tls_and_only_localhost_without():
    assert config.trusted_proxies(None, tls_on=True) == []
    assert config.trusted_proxies(None, tls_on=False) == ["127.0.0.1"]
    assert config.trusted_proxies(" 10.0.0.5, 10.1.0.0/16 ", tls_on=True) == ["10.0.0.5", "10.1.0.0/16"]


def test_a_client_cannot_choose_its_address_with_x_forwarded_for(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXIES", config.trusted_proxies(None, tls_on=True))
    assert client_seen(serve.server_options()) == PEER
    assert client_seen(serve.server_options(), forwarded="9.9.9.9, 10.0.0.1") == PEER


def test_a_configured_proxy_still_passes_the_real_client_on(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXIES", ["10.0.0.5"])
    assert client_seen(serve.server_options(), peer="10.0.0.5", forwarded="198.51.100.9") == "198.51.100.9"
    # Anyone else's header is still ignored.
    assert client_seen(serve.server_options(), peer=PEER, forwarded="198.51.100.9") == PEER


class FailureDB:
    """sign_in_failures and one user, as the login route uses them."""

    def __init__(self):
        self.failures = []

    async def fetchone(self, sql, *args):
        if "COUNT(*) >=" in sql:
            limit, key, _ = args
            return {"blocked": self.failures.count(key) >= limit}
        if "FROM users WHERE email" in sql:
            return {"id": 1, "password_hash": "stored-hash"}
        raise AssertionError(f"unexpected fetchone: {sql}")

    async def execute(self, sql, *args):
        if "INSERT INTO sign_in_failures" in sql:
            self.failures.append(args[0])
            return 1
        if "DELETE FROM sign_in_failures" in sql:
            self.failures = [k for k in self.failures if k != args[0]]
            return 1
        raise AssertionError(f"unexpected execute: {sql}")


@pytest.fixture
def sign_in(monkeypatch):
    fake = FailureDB()
    monkeypatch.setattr(web.db, "fetchone", fake.fetchone)
    monkeypatch.setattr(web.db, "execute", fake.execute)
    checked = []

    def check_password(stored, password):
        checked.append(password)
        return False

    monkeypatch.setattr(security, "check_password", check_password)

    async def form_data(request):
        return {"email": "vic@example.com", "password": "guess", "csrf": "x"}

    monkeypatch.setattr(web, "form_data", form_data)
    monkeypatch.setattr(web, "render", lambda request, template, **ctx: ctx["error"])

    def attempt(address):
        request = SimpleNamespace(client=SimpleNamespace(host=address), session={})
        return asyncio.run(web.login(request))

    return attempt, checked


def test_guesses_spread_over_many_addresses_are_still_limited_per_account(sign_in):
    attempt, checked = sign_in
    for n in range(web.ACCOUNT_FAILURE_LIMIT):
        assert "don't match" in attempt(f"198.51.100.{n}")
    # A new address doesn't buy another guess at this account.
    assert "Too many attempts" in attempt("198.51.100.250")
    assert len(checked) == web.ACCOUNT_FAILURE_LIMIT


def test_one_address_is_still_limited_after_five_failures(sign_in):
    attempt, checked = sign_in
    for _ in range(web.FAILURE_LIMIT):
        attempt("198.51.100.1")
    assert "Too many attempts" in attempt("198.51.100.1")
    assert len(checked) == web.FAILURE_LIMIT


def test_plain_http_startup_note_names_the_trusted_proxies_and_the_fix(monkeypatch):
    """Review follow-up (#86): with the default 127.0.0.1, a proxy on the Docker bridge
    gateway is silently ignored. The plain-HTTP startup note must name the trusted
    addresses and point at FLEETWRIGHT_TRUSTED_PROXIES."""
    monkeypatch.setattr(config, "TRUSTED_PROXIES", config.trusted_proxies(None, tls_on=False))
    note = serve.proxy_hint()
    assert "127.0.0.1" in note
    assert "FLEETWRIGHT_TRUSTED_PROXIES" in note
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [])
    assert "no address" in serve.proxy_hint()
