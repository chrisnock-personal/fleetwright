"""Browser tests: on a phone the overview status tiles sit two to a row, and the top tabs keep
Overview, Hosts and Runs in view with the rest under More. Desktop shows every tab inline.

Runs against the same sample server and signed-in page as the notifications tests:
    python3 -m pytest -q tests/browser/test_phone_tiles_tabs_ui.py
"""

import pytest

import test_notifications_ui

# Skips the module where Playwright isn't installed, as the other browser tests do.
expect = test_notifications_ui.playwright_sync.expect
base_url = test_notifications_ui.base_url
page = test_notifications_ui.page


def _no_side_scroll(page):
    assert page.evaluate("document.documentElement.scrollWidth - window.innerWidth") <= 0


@pytest.mark.parametrize("width", [360, 390])
def test_overview_status_tiles_sit_two_to_a_row_on_a_phone(page, base_url, width):
    page.set_viewport_size({"width": width, "height": 780})
    page.goto(f"{base_url}/overview-sample")
    tiles = page.locator(".kpis-status .kpi")
    assert tiles.count() == 5
    boxes = [tiles.nth(i).bounding_box() for i in range(5)]
    assert len({round(b["x"]) for b in boxes}) == 2  # two columns
    assert len({round(b["width"]) for b in boxes}) == 1  # same width
    assert boxes[0]["y"] < boxes[2]["y"] < boxes[4]["y"]  # rows stack down the page
    assert boxes[0]["y"] == boxes[1]["y"]  # first two side by side
    for b in boxes:
        assert b["width"] >= 150
    _no_side_scroll(page)


def test_desktop_status_tiles_keep_their_row(page, base_url):
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{base_url}/overview-sample")
    boxes = [page.locator(".kpis-status .kpi").nth(i).bounding_box() for i in range(5)]
    assert len({round(b["y"]) for b in boxes}) == 1  # all five on one row, as before
    _no_side_scroll(page)


@pytest.mark.parametrize("width", [360, 390])
def test_phone_tabs_keep_three_in_view_and_put_the_rest_under_more(page, base_url, width):
    page.set_viewport_size({"width": width, "height": 780})
    page.goto(f"{base_url}/hosts")
    for name in ("Overview", "Hosts", "Runs"):
        link = page.get_by_role("link", name=name, exact=True)
        expect(link).to_be_visible()
        assert link.bounding_box()["height"] >= 44
    more = page.get_by_role("button", name="More", exact=True)
    expect(more).to_be_visible()
    assert more.bounding_box()["height"] >= 44
    assert more.get_attribute("aria-expanded") == "false"
    for name in ("Schedules", "Reports", "Settings"):
        expect(page.get_by_role("link", name=name, exact=True)).to_be_hidden()

    # The tabs stay on one row: More sits level with Overview.
    row = page.get_by_role("link", name="Overview", exact=True).bounding_box()
    more_box = more.bounding_box()
    assert abs((row["y"] + row["height"] / 2) - (more_box["y"] + more_box["height"] / 2)) < 2

    more.click()
    assert more.get_attribute("aria-expanded") == "true"
    for name in ("Schedules", "Reports", "Settings"):
        link = page.get_by_role("link", name=name, exact=True)
        expect(link).to_be_visible()
        assert link.bounding_box()["height"] >= 44
    _no_side_scroll(page)

    page.keyboard.press("Escape")
    expect(page.get_by_role("link", name="Schedules", exact=True)).to_be_hidden()
    assert more.get_attribute("aria-expanded") == "false"

    more.click()
    expect(page.get_by_role("link", name="Reports", exact=True)).to_be_visible()
    page.mouse.click(width - 8, 700)  # a tap outside closes it
    expect(page.get_by_role("link", name="Reports", exact=True)).to_be_hidden()


@pytest.mark.parametrize("width", [360, 390])
def test_phone_more_button_marks_the_current_tab_when_it_is_under_more(page, base_url, width):
    page.set_viewport_size({"width": width, "height": 780})
    page.goto(f"{base_url}/schedules")
    more = page.get_by_role("button", name="More", exact=True)
    assert "current" in (more.get_attribute("class") or "")
    more.click()
    expect(page.get_by_role("link", name="Schedules", exact=True)).to_have_attribute("aria-current", "page")
    _no_side_scroll(page)


def test_desktop_tabs_show_inline_without_more(page, base_url):
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{base_url}/hosts")
    expect(page.get_by_role("button", name="More", exact=True)).to_be_hidden()
    for name in ("Overview", "Hosts", "Runs", "Schedules", "Reports"):
        expect(page.get_by_role("link", name=name, exact=True)).to_be_visible()
    _no_side_scroll(page)
