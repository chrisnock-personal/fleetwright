"""Templates ask the action (may('hosts.scan')) instead of checking a role themselves (#41).
The server still checks the same declaration in the action, so a button can't drift from it."""

import re
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from fleetwright import actions, webcommon
from fleetwright.actions.core import RANK

TEMPLATES = Path(webcommon.__file__).parent / "templates"


@pytest.mark.parametrize("action_name,role", [
    ("hosts.scan", "operator"),
    ("policies.save", "operator"),
    ("bookings.approve", "admin"),
    ("hosts.list", "viewer"),
])
def test_may_uses_the_actions_own_role(action_name, role):
    assert actions.ACTIONS[action_name].role == role
    for r, rank in RANK.items():
        assert webcommon.may({"role": r}, action_name) == (rank >= RANK[role]), r
    assert not webcommon.may(None, action_name)


def test_may_names_an_unknown_action():
    with pytest.raises(ValueError, match="no.such.action"):
        webcommon.may({"role": "admin"}, "no.such.action")


def test_templates_do_not_check_fixed_roles_with_can():
    for path in TEMPLATES.glob("*.html"):
        src = path.read_text()
        assert not re.search(r"can\(current_user,\s*['\"](?:viewer|operator|admin)['\"]\)", src), \
            f"{path.name} checks a role itself; ask the action with may()"


def page(role, **ctx):
    """Render a real template the way webcommon.render() does, with no database involved."""
    return webcommon.templates.env.get_template(ctx.pop("name")).render(
        current_user={"id": 1, "name": "Vic", "email": "vic@example.com", "role": role},
        csrf="token", flashes=[], request=SimpleNamespace(query_params={}), **ctx)


def overview_ctx():
    return dict(name="overview.html", groups=[],
                t={"hosts": 1, "agents": 1, "ssh": 0, "last_scan": None, "with_updates": 0,
                   "with_security": 0, "reboot": 0, "unreachable": 0, "unreachable_agent": 0},
                pkgs={"pending": 0, "advisories": 0, "critical_hosts": 0},
                runs24={"runs": 0, "failed": 0, "active": 0},
                runs=[], days=[{"day": datetime(2026, 11, 26), "hosts": 0, "failed": 0}],
                peak=1, oses=[], top_os="Fedora", attention=[])


def test_a_viewer_sees_no_operator_buttons():
    html = page("viewer", **overview_ctx())
    assert "Scan all" not in html
    assert 'href="/hosts/new">Add hosts' not in html


def test_an_operator_sees_the_operator_buttons():
    html = page("operator", **overview_ctx())
    assert "Scan all" in html
    assert 'href="/hosts/new">Add hosts' in html


def schedules_ctx():
    booking = {"id": 7, "status": "needs_approval", "run_id": None, "approved_by": None,
               "window_start": datetime(2026, 11, 27, 2, 0), "window_end": datetime(2026, 11, 27, 4, 0),
               "title": "Nightly", "target_text": "All hosts", "selection": {"mode": "all"},
               "reboot": "never", "created_by": "Vic"}
    return dict(name="schedules.html", policies=[], bookings=[booking], week=[], booked=1, on_count=0)


def test_an_operator_sees_no_admin_button():
    html = page("operator", **schedules_ctx())
    assert "value=\"approve\"" not in html
    assert "value=\"cancel\"" in html                     # bookings.cancel is an operator action


def test_an_admin_sees_the_admin_button():
    html = page("admin", **schedules_ctx())
    assert "value=\"approve\"" in html


def host_ctx(**keys):
    h = {"id": 3, "name": "web-01", "mode": "ssh", "address": "10.0.0.1", "port": 22, "credential_id": 7,
         "group_id": None, "tags": [], "held": [], "ssh_host_key": None, "ssh_known_hosts": [],
         "os_holds": [], "phased_updates": [], "snapd": None, "auto_updates": None, "policies": [],
         "same_machine_id": [], **keys}
    return dict(name="host.html", h=h, server_agent={"version": "0", "bundle": "x", "files": {}}, twins=[],
                pending=[], counts={}, kind="all", new_pkgs=[], history=[], changes=[], active_task=None,
                policies=[], groups=[], keys=[{"id": 7, "name": "fleet", "username": "fw"}])


def test_an_operator_sees_recorded_host_keys_and_the_address_as_read_only():
    html = page("operator", **host_ctx(ssh_host_key="ssh-ed25519 AAAA"))
    assert "Save host keys" not in html and "needs an admin" in html
    assert 'name="address" value="10.0.0.1" readonly' in html
    # With nothing recorded yet, an operator may still paste keys and edit the address.
    html = page("operator", **host_ctx())
    assert "Save host keys" in html and 'name="address" value="10.0.0.1" >' in html


def test_an_admin_can_still_change_recorded_host_keys():
    html = page("admin", **host_ctx(ssh_host_key="ssh-ed25519 AAAA"))
    assert "Save host keys" in html and "needs an admin" not in html


def test_cancel_names_the_install_and_asks_inline_not_with_window_confirm():
    html = page("operator", **schedules_ctx())
    assert "Cancel the 02:00 install for Nightly?" in html          # names the install (#95)
    assert "Keep the install" in html and "Yes, cancel it" in html
    assert "inline-confirm" in html
    cancel_form = html[html.index('value="cancel"') - 400:html.index('value="cancel"')]
    assert "data-confirm" not in cancel_form                        # no window.confirm for bookings


def test_overview_tiles_show_a_clear_none_waiting_when_zero():
    html = page("viewer", **overview_ctx())
    assert html.count("None waiting") == 4          # updates, security, reboot and unreachable are all 0
    assert "See runs" in html


def test_overview_tiles_name_the_next_step_when_there_is_work():
    ctx = overview_ctx()
    ctx["t"].update(with_updates=2, with_security=2, reboot=1, unreachable=1, unreachable_agent=1)
    ctx["runs24"] = {"runs": 3, "failed": 1, "active": 0}
    html = page("viewer", **ctx)
    assert html.count(">Review<") == 2
    assert "See hosts" in html and "Check" in html
    assert "1 with failures: review" in html


def test_updates_chart_states_the_numbers_in_text_before_the_bars():
    ctx = overview_ctx()
    ctx["days"] = [{"day": datetime(2026, 11, 26), "hosts": 2, "failed": 0},
                   {"day": datetime(2026, 11, 27), "hosts": 0, "failed": 0}]
    ctx["peak"] = 2
    html = page("viewer", **ctx)
    assert "2 updates in 14 days" in html
    assert html.index("2 updates in 14 days") < html.index('class="bars"')
