"""An email channel's SMTP port is checked when it is saved (#101): a blank port
keeps the default, and anything but 1 to 65535 is refused at once."""

import pytest

from fleetwright.actions import admin
from fleetwright.actions.core import ActionError

GOOD = {"host": "smtp.example.net", "from": "ops@example.net", "to": "team@example.net"}


def _cfg(port):
    return admin.channel_config("email", {**GOOD, "port": port})


@pytest.mark.parametrize("port", ["1", "25", "587", "65535"])
def test_valid_ports_are_kept(port):
    assert _cfg(port)["port"] == port


def test_blank_port_is_allowed():
    assert _cfg("")["port"] == ""


@pytest.mark.parametrize("port", ["0", "65536", "99999", "-25", "25.5", "abc", "²"])
def test_out_of_range_or_non_numeric_port_is_refused(port):
    with pytest.raises(ActionError) as e:
        _cfg(port)
    assert any("1 to 65535" in m for m in e.value.errors)
