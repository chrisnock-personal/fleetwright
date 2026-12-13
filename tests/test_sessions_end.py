"""Signing out, a new password or a reset link ends the person's other sessions (#81).

The session cookie is stateless and lasts 14 days, so these drive the real app
(session middleware, CSRF and the sign-in guard) against a real Postgres. Set
TEST_DATABASE_URL to a throwaway database to run them, as for test_postgres_real.py.
"""

import asyncio
import os
import re
from urllib.parse import urlencode

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import dict_row

from fleetwright import config, db, security, web
from fleetwright.actions import admin as admin_actions
from fleetwright.actions.core import Principal

EMAIL, PASSWORD = "vic@example.com", "right-password-123"


@pytest.fixture
def pg(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL is not set; no real Postgres to test against")

    monkeypatch.setattr(config, "DATABASE_URL", url)
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(asyncio.to_thread(db._apply_migrations, url))
        with psycopg.connect(url, autocommit=True, row_factory=dict_row) as raw:
            names = [r["tablename"] for r in raw.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename NOT LIKE '\\_yoyo%' ORDER BY tablename").fetchall()]
            if names:
                raw.execute(sql.SQL("TRUNCATE TABLE {} RESTART IDENTITY CASCADE").format(
                    sql.SQL(", ").join(sql.Identifier(n) for n in names)))
        loop.run_until_complete(db.open_pool())
        yield loop
    finally:
        loop.run_until_complete(db.close_pool())
        loop.close()


class Browser:
    """One browser: keeps its own session cookie and talks to the app in-process."""

    def __init__(self):
        self.cookie = None

    async def request(self, method: str, path: str, form: dict | None = None):
        body = urlencode(form).encode() if form is not None else b""
        headers = [(b"host", b"testserver")]
        if form is not None:
            headers.append((b"content-type", b"application/x-www-form-urlencoded"))
        if self.cookie:
            headers.append((b"cookie", self.cookie.encode()))
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
                 "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
                 "root_path": "", "headers": headers, "client": ("127.0.0.1", 50000),
                 "server": ("testserver", 80)}
        sent, out = False, {"status": None, "headers": [], "body": b""}

        async def receive():
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
                out["headers"] = [(k.decode().lower(), v.decode()) for k, v in message["headers"]]
            elif message["type"] == "http.response.body":
                out["body"] += message.get("body", b"")

        await web.app(scope, receive, send)
        for name, value in out["headers"]:
            if name == "set-cookie" and value.startswith("fleetwright_session="):
                self.cookie = value.split(";", 1)[0]
        location = dict(out["headers"]).get("location", "")
        return out["status"], location, out["body"].decode(errors="replace")

    async def csrf(self, path: str) -> str:
        _, _, page = await self.request("GET", path)
        return re.search(r'name="csrf" value="([^"]+)"', page).group(1)

    async def sign_in(self):
        token = await self.csrf("/login")
        status, location, _ = await self.request(
            "POST", "/login", {"csrf": token, "email": EMAIL, "password": PASSWORD, "next": "/"})
        assert (status, location) == (303, "/"), "sign-in should succeed"
        assert await self.signed_in()

    async def signed_in(self) -> bool:
        status, location, _ = await self.request("GET", "/runs")
        assert status in (200, 303, 307), status
        return status == 200

    async def sign_out(self):
        _, _, page = await self.request("GET", "/runs")
        token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        status, location, _ = await self.request("POST", "/logout", {"csrf": token})
        assert location == "/login"


async def _admin() -> int:
    return await web._create_first_admin("Vic", EMAIL, security.hash_password(PASSWORD))


def test_signing_out_ends_the_other_sessions(pg):
    async def check():
        await _admin()
        laptop, stolen = Browser(), Browser()
        await laptop.sign_in()
        await stolen.sign_in()

        await laptop.sign_out()
        assert not await laptop.signed_in()
        # The other session (or a copied cookie) no longer works either.
        assert not await stolen.signed_in()
        # Signing in again starts a fresh session that works.
        await laptop.sign_in()
        assert await laptop.signed_in()

    pg.run_until_complete(check())


def test_a_copied_cookie_stops_working_after_sign_out(pg):
    async def check():
        await _admin()
        laptop = Browser()
        await laptop.sign_in()
        copy = Browser()
        copy.cookie = laptop.cookie
        assert await copy.signed_in()

        await laptop.sign_out()
        assert not await copy.signed_in()

    pg.run_until_complete(check())


def test_a_reset_link_ends_the_persons_sessions(pg):
    async def check():
        admin_id = await _admin()
        uid = await db.fetchval("""INSERT INTO users (email, name, role, password_hash)
                                   VALUES ('ola@example.com', 'Ola', 'operator', %s) RETURNING id""",
                                security.hash_password("old-password-123"))
        ola = Browser()
        token = await ola.csrf("/login")
        await ola.request("POST", "/login", {"csrf": token, "email": "ola@example.com",
                                             "password": "old-password-123", "next": "/"})
        assert await ola.signed_in()

        # An admin resets a compromised account: the intruder's session ends at once.
        link = await admin_actions.setup_link(Principal(admin_id, "Vic", "admin"), uid)
        assert not await ola.signed_in()

        # Setting the new password from the link signs that browser in; an older
        # session made before the reset stays out.
        welcome = Browser()
        token = await welcome.csrf(f"/welcome/{link['token']}")
        status, location, _ = await welcome.request(
            "POST", f"/welcome/{link['token']}",
            {"csrf": token, "password": "new-password-456", "confirm": "new-password-456"})
        assert (status, location) == (303, "/")
        assert await welcome.signed_in()
        assert not await ola.signed_in()

    pg.run_until_complete(check())


def test_setting_a_password_ends_sessions_from_before_it(pg):
    async def check():
        admin_id = await _admin()
        uid = await db.fetchval("""INSERT INTO users (email, name, role, password_hash)
                                   VALUES ('ola@example.com', 'Ola', 'operator', %s) RETURNING id""",
                                security.hash_password("old-password-123"))
        # A link made earlier (so the reset itself isn't what signs the old session out).
        link = await admin_actions.setup_link(Principal(admin_id, "Vic", "admin"), uid)
        old = Browser()
        token = await old.csrf("/login")
        await old.request("POST", "/login", {"csrf": token, "email": "ola@example.com",
                                             "password": "old-password-123", "next": "/"})
        assert await old.signed_in()

        fresh = Browser()
        token = await fresh.csrf(f"/welcome/{link['token']}")
        await fresh.request("POST", f"/welcome/{link['token']}",
                            {"csrf": token, "password": "new-password-456", "confirm": "new-password-456"})
        assert await fresh.signed_in()
        assert not await old.signed_in()

    pg.run_until_complete(check())


def test_sessions_from_before_the_upgrade_still_work(pg):
    async def check():
        await _admin()
        browser = Browser()
        await browser.sign_in()
        # A cookie made before session versions existed has no "sv": it counts as
        # version 0, so upgrading signs nobody out.
        import base64, json
        from itsdangerous import TimestampSigner
        signer = TimestampSigner(security.session_secret() if config.SECRET_KEY else "unset")
        data = json.loads(base64.b64decode(signer.unsign(browser.cookie.split("=", 1)[1])))
        data.pop("sv", None)
        browser.cookie = "fleetwright_session=" + signer.sign(
            base64.b64encode(json.dumps(data).encode())).decode()
        assert await browser.signed_in()

    pg.run_until_complete(check())
