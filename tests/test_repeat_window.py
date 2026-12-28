"""Repeating windows (#117): the Once / Repeating form becomes an auto-install policy.

Pure checks on the form-to-policy mapping and the preview, plus the rendered pages.
No database is used.
"""

import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_templates import page  # noqa: E402

from fleetwright.actions.core import ActionError, Principal  # noqa: E402
from fleetwright.actions.schedules import check_policy  # noqa: E402
from fleetwright.views.schedules import _next_runs, repeat_policy_from_form  # noqa: E402


def repeat_form(**over):
    form = {"when": "repeat", "hosts": ["3", "4"], "what": "kinds", "kinds": ["security", "kernel"],
            "repeat": "weekly", "weekdays": ["1"], "at_time": "02:00", "window_minutes": "120",
            "title": "Tue DB hosts", "reboot": "if_needed", "exclude": "", "tags": ""}
    form.update(over)
    return form


def test_a_repeating_window_becomes_an_enabled_policy_for_the_chosen_hosts():
    p = repeat_policy_from_form(repeat_form())
    assert p["enabled"] is True
    assert p["repeat"] == "weekly" and p["weekdays"] == [1]
    assert p["target"]["hosts"] == [3, 4]
    assert p["selection"] == {"mode": "kinds", "kinds": ["security", "kernel"], "min_severity": "", "exclude": []}
    assert p["at_time"] == "02:00" and p["window_minutes"] == 120
    assert p["name"] == "Tue DB hosts"


def test_a_repeating_window_never_pins_picked_versions():
    with pytest.raises(ActionError) as e:
        repeat_policy_from_form(repeat_form(what="packages"))
    assert e.value.code == "invalid"
    assert any("not picked versions" in m for m in e.value.errors)


def test_a_repeat_without_a_default_name_gets_one_from_its_settings():
    p = repeat_policy_from_form(repeat_form(title="", repeat="daily", weekdays=[]))
    assert p["name"] == "Daily 02:00, security, kernel, 2 hosts"
    assert p["repeat"] == "daily"


def test_a_host_only_target_passes_the_policy_check():
    p = repeat_policy_from_form(repeat_form())
    checked = check_policy(p)
    assert checked["target"]["hosts"] == [3, 4]


def test_a_policy_with_no_hosts_groups_tags_or_all_is_still_refused():
    p = repeat_policy_from_form(repeat_form(hosts=[]))
    with pytest.raises(ActionError) as e:
        check_policy(p)
    assert any("some hosts" in m for m in e.value.errors)


def test_a_weekly_repeat_with_no_day_is_refused():
    p = repeat_policy_from_form(repeat_form(weekdays=[]))
    with pytest.raises(ActionError) as e:
        check_policy(p)
    assert any("day of the week" in m for m in e.value.errors)


def test_the_preview_lists_the_next_three_tuesdays_in_the_window():
    runs = _next_runs(repeat_form())
    assert len(runs) == 3
    assert all("02:00–04:00" in r for r in runs)
    assert all(r.split(",")[0].startswith("Tue") for r in runs)


def test_the_preview_is_empty_when_no_day_is_picked():
    assert _next_runs(repeat_form(weekdays=[])) == []


def book_ctx(form):
    return dict(name="book.html", hosts=[], pins=None, pin_rows=[], groups=[], kinds=["security", "kernel"],
                severities=["low"], form=form, errors=[], http_status=200)


def test_the_book_page_offers_once_or_repeating_and_the_repeat_fields():
    html = page("operator", **book_ctx(dict(when="repeat", repeat="weekly", weekdays=["1"], at_time="02:00",
                                            window_minutes="120", preview=["Tue 05 Jan 2027, 02:00–04:00"])))
    assert "Once, at a set time" in html and "Repeating" in html
    assert 'name="repeat" value="weekly" checked' in html
    assert 'name="weekdays" value="1" checked' in html
    assert "Next 3 runs" in html and "Tue 05 Jan 2027, 02:00–04:00" in html
    assert "Save repeating window" in html
    assert "Not for repeating windows" in html


def policy(**over):
    p = {"id": 9, "name": "Tue DB hosts", "enabled": True, "selection": {"mode": "kinds", "kinds": ["security"]},
         "target_text": "tag pci", "schedule": "Tue 02:00, 2 h window", "when_text": "Tue 02:00, 2 h window",
         "reboot": "if_needed", "batch_size": 1, "batch_percent": 0, "canary": False,
         "next_run_at": datetime(2027, 1, 5, 2, 0, tzinfo=timezone.utc)}
    p.update(over)
    return p


def test_a_policy_row_can_be_removed_with_an_inline_confirm_that_keeps_it_by_default():
    from test_templates import schedules_ctx
    html = page("operator", **dict(schedules_ctx(), policies=[policy()]))
    assert "Yes, remove it" in html and "Keep it" in html
    assert "It won't run again" in html
    assert 'action="/schedules/policies/9/action"' in html
    assert 'value="delete"' in html


def test_a_viewer_cannot_see_the_remove_control():
    from test_templates import schedules_ctx
    html = page("viewer", **dict(schedules_ctx(), policies=[policy()]))
    assert "Yes, remove it" not in html


def test_two_unnamed_repeats_save_with_numbered_names(monkeypatch):
    """Two repeats with the same settings used to clash on the default name. The second is numbered."""
    import asyncio

    from fleetwright.actions import schedules as sched

    saved: list[str] = []

    async def fetch(sql_text, *args):
        prefix = args[0]
        return [{"name": n} for n in saved if n == prefix or n.startswith(prefix + " (")]

    async def fetchval(sql_text, *args):
        name = args[0]
        if name in saved:  # the same check the real unique index makes
            raise Exception('duplicate key value violates unique constraint "policies_name_key"')
        saved.append(name)
        return len(saved)

    async def noop(*args, **kwargs):
        return None

    monkeypatch.setattr(sched.db, "fetch", fetch)
    monkeypatch.setattr(sched.db, "fetchval", fetchval)
    monkeypatch.setattr(sched.db, "audit", noop)
    who = Principal(user_id=1, name="Chris", role="operator")
    first = asyncio.run(sched.save_policy(who, repeat_policy_from_form(repeat_form(title=""))))
    second = asyncio.run(sched.save_policy(who, repeat_policy_from_form(repeat_form(title=""))))
    assert first["policy_id"] == 1 and second["policy_id"] == 2
    assert saved == ["Weekly 02:00, security, kernel, 2 hosts", "Weekly 02:00, security, kernel, 2 hosts (2)"]
