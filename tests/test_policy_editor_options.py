"""Policy editor drop-downs (#100): a stored value that is not in the list must still show.

Otherwise no option is selected, the browser submits the first one, and Save
silently changes the policy.
"""

import datetime
import re

from starlette.requests import Request

from fleetwright.webcommon import templates


def _select(html: str, name: str) -> str:
    m = re.search(rf'<select id="{name}" name="{name}">(.*?)</select>', html, re.S)
    assert m, f"no select {name}"
    return m.group(1)


def _selected(options: str) -> list[str]:
    return re.findall(r'<option value="([^"]*)" selected', options)


def _values(options: str) -> list[str]:
    return re.findall(r'<option value="([^"]*)"', options)


def _page(**over) -> str:
    p = {"id": 7, "name": "p", "repeat": "daily", "max_hours": 4, "window_minutes": 120,
         "max_failures": 2, "target": {"all": True}, "selection": {"mode": "all"}, "enabled": True,
         "batch_size": 0, "batch_percent": 10, "canary": False, "reboot": "if_needed", "tags": [],
         "groups": [], "exclude_tags": [], "weekdays": [], "monthday": 1, "at_time": datetime.time(2, 0)}
    p.update(over)
    req = Request({"type": "http", "method": "GET", "path": "/", "query_string": b"", "headers": []})
    tpl = templates.get_template("policy.html")
    return tpl.render(request=req, p=p, groups=[], tags=[], weekdays=[], errors=[], preview={"hosts": 0, "updates": 0, "affected": 0, "reboot_hosts": 0},
                      runs=[], http_status=200, severities=[], kinds=[], csrf="", flashes=[],
                      current_user=None)


def test_stored_values_in_the_list_are_selected_as_before():
    html = _page()
    assert _selected(_select(html, "max_failures")) == ["2"]
    assert _selected(_select(html, "window_minutes")) == ["120"]
    assert _selected(_select(html, "max_hours")) == ["4"]


def test_stored_values_outside_the_list_are_kept_and_selected():
    html = _page(max_failures=4, window_minutes=90, max_hours=3)
    assert _selected(_select(html, "max_failures")) == ["4"]
    assert _selected(_select(html, "window_minutes")) == ["90"]
    assert _selected(_select(html, "max_hours")) == ["3"]
    assert _values(_select(html, "max_failures")) == ["0", "1", "2", "3", "4", "5", "10"]
    assert "90 minutes" in _select(html, "window_minutes")
    assert "3 hours" in _select(html, "max_hours")


def test_zero_failures_still_means_never_stop():
    html = _page(max_failures=0)
    assert _selected(_select(html, "max_failures")) == ["0"]
    assert "Never stop" in _select(html, "max_failures")
