"""Notification channel secrets: a stored secret is not kept when the channel's
address changes, so it is never sent to a new destination without a new one."""

import asyncio

import pytest

from fleetwright import notify
from fleetwright.actions import admin
from fleetwright.actions.core import Principal

OLD_URL = "https://ntfy.example.net/alerts"
NEW_URL = "https://ntfy.example.org/alerts"
EVENT = next(iter(notify.EVENTS))


def _old_row(kind="ntfy", config=None):
    return {"id": 3, "kind": kind, "name": "Pager", "secret_enc": "enc-old",
            "config": config if config is not None else {"url": OLD_URL}}


@pytest.fixture
def db(monkeypatch):
    calls = {"execute": [], "row": None}

    async def fetchone(sql, *args):
        return calls["row"]

    async def execute(sql, *args):
        calls["execute"].append((sql, args))

    async def audit(*args, **kwargs):
        return None

    monkeypatch.setattr(admin.db, "fetchone", fetchone)
    monkeypatch.setattr(admin.db, "execute", execute)
    monkeypatch.setattr(admin.db, "audit", audit)
    monkeypatch.setattr(admin.security, "encrypt", lambda value: f"enc-{value}")
    return calls


def _save(channel_id, url, secret=None, clear_secret=False):
    who = Principal(user_id=1, name="Chris", role="admin")
    return asyncio.run(admin.save_channel.__wrapped__(
        who, name="Pager", events=[EVENT], config={"url": url}, secret=secret,
        clear_secret=clear_secret, channel_id=channel_id))


def _stored_secret(calls):
    sql, args = calls["execute"][-1]
    assert sql.lstrip().startswith("UPDATE notify_channels")
    return args[2]


def test_same_address_keeps_the_stored_secret(db):
    db["row"] = _old_row()
    _save(3, OLD_URL)
    assert _stored_secret(db) == "enc-old"


def test_changed_address_drops_the_stored_secret(db):
    db["row"] = _old_row()
    _save(3, NEW_URL)
    assert _stored_secret(db) is None


def test_changed_address_with_a_new_secret_stores_the_new_one(db):
    db["row"] = _old_row()
    _save(3, NEW_URL, secret="fresh")
    assert _stored_secret(db) == "enc-fresh"


def test_clearing_still_clears(db):
    db["row"] = _old_row()
    _save(3, OLD_URL, clear_secret=True)
    assert _stored_secret(db) is None


def test_email_host_change_drops_the_stored_secret(db):
    row = _old_row(kind="email", config={"host": "smtp.example.net", "port": "587", "security": "starttls",
                                         "username": "alerts", "from": "a@example.net", "to": "b@example.net"})
    db["row"] = row
    who = Principal(user_id=1, name="Chris", role="admin")
    asyncio.run(admin.save_channel.__wrapped__(
        who, name="Pager", events=[EVENT], config={"host": "smtp.example.org", "port": "587",
                                                  "security": "starttls", "username": "alerts",
                                                  "from": "a@example.net", "to": "b@example.net"},
        channel_id=3))
    assert _stored_secret(db) is None


def test_email_change_that_keeps_the_host_keeps_the_secret(db):
    row = _old_row(kind="email", config={"host": "smtp.example.net", "port": "587", "security": "starttls",
                                         "username": "alerts", "from": "a@example.net", "to": "b@example.net"})
    db["row"] = row
    who = Principal(user_id=1, name="Chris", role="admin")
    asyncio.run(admin.save_channel.__wrapped__(
        who, name="Pager", events=[EVENT], config={"host": "smtp.example.net", "port": "587",
                                                  "security": "starttls", "username": "alerts",
                                                  "from": "a@example.net", "to": "c@example.net"},
        channel_id=3))
    assert _stored_secret(db) == "enc-old"


EMAIL_CFG = {"host": "smtp.example.net", "port": "587", "security": "starttls",
             "username": "alerts", "from": "a@example.net", "to": "b@example.net"}


def _save_email(db, **changes):
    db["row"] = _old_row(kind="email", config=EMAIL_CFG)
    cfg = {**EMAIL_CFG, **changes}
    who = Principal(user_id=1, name="Chris", role="admin")
    return asyncio.run(admin.save_channel.__wrapped__(
        who, name="Pager", events=[EVENT], config=cfg, channel_id=3))


def test_email_port_change_drops_the_stored_secret(db):
    _save_email(db, port="465")
    assert _stored_secret(db) is None


def test_email_security_change_drops_the_stored_secret(db):
    _save_email(db, security="none")
    assert _stored_secret(db) is None


def test_email_security_change_reports_the_destination_reason(db):
    result = _save_email(db, security="ssl")
    assert result["secret_removed"] == "destination"


def test_clearing_reports_the_cleared_reason(db):
    db["row"] = _old_row()
    result = _save(3, OLD_URL, clear_secret=True)
    assert result["secret_removed"] == "cleared"


def test_keeping_the_secret_reports_nothing_removed(db):
    db["row"] = _old_row()
    result = _save(3, OLD_URL)
    assert result["secret_removed"] == ""
