"""An enrolment token's use limit: blank means no limit, a whole number of 1 or more
is a limit, and anything else is refused. Refused values must never be stored as
an unlimited token."""

import asyncio

import pytest

from fleetwright import db
from fleetwright.actions import admin
from fleetwright.actions.core import ActionError, Principal

ADMIN = Principal(user_id=1, name="admin", role="admin")


@pytest.mark.parametrize("value", [None, "", "   "])
def test_blank_means_no_limit(value):
    assert admin.checked_uses(value) is None


@pytest.mark.parametrize("value, expected", [(1, 1), ("1", 1), (" 5 ", 5), ("250", 250)])
def test_a_whole_number_of_one_or_more_is_the_limit(value, expected):
    assert admin.checked_uses(value) == expected


@pytest.mark.parametrize("value", [0, "0", "-1", -1, "five", "1.0", 1.0, "2e3", True, "١"])
def test_anything_else_is_refused(value):
    with pytest.raises(ActionError) as e:
        admin.checked_uses(value)
    assert e.value.code == "invalid"


@pytest.mark.parametrize("value", ["0", "-1", "five", "1.0"])
def test_a_refused_limit_stores_nothing(monkeypatch, value):
    stored = []

    async def fetchval(sql, *args):
        stored.append(args)
        return 1

    async def audit(*args, **kwargs):
        return None

    monkeypatch.setattr(db, "fetchval", fetchval)
    monkeypatch.setattr(db, "audit", audit)
    with pytest.raises(ActionError):
        asyncio.run(admin.create_enroll_token(ADMIN, "label", uses=value))
    assert stored == []
