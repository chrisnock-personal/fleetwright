"""Browser tests: on a phone the header is one row and settings sections sit behind a menu (#103)."""

import pytest
import test_notifications_ui

# Reuses the sample server and signed-in page of the notifications tests.
base_url = test_notifications_ui.base_url
page = test_notifications_ui.page


def _height(loc) -> float:
    return loc.bounding_box()["height"]


def _no_side_scroll(page):
    assert page.evaluate("document.documentElement.scrollWidth - window.innerWidth") <= 0


@pytest.mark.parametrize("width", [360, 390])
def test_phone_header_is_one_row_and_the_title_is_on_the_first_screen(page, width):
    page.set_viewport_size({"width": width, "height": 780})
    page.reload()
    brand = page.locator("header.top .brand").bounding_box()
    for name in ("Search", "Menu"):
        box = page.get_by_role("button", name=name, exact=True).bounding_box()
        assert box["width"] >= 44 and box["height"] >= 44
        assert abs((box["y"] + box["height"] / 2) - (brand["y"] + brand["height"] / 2)) < 2
    assert _height(page.locator("header.top")) <= 130  # brand row and section strip
    assert page.locator("main h1").bounding_box()["y"] < 390
    assert not page.locator("header .tools").is_visible()
    # The current section is in view: its tab, or More when the tab sits under More (Settings here).
    assert page.locator("nav.sections .current").first.bounding_box()["height"] >= 44
    _no_side_scroll(page)


@pytest.mark.parametrize("width", [360, 390])
def test_phone_search_and_menu_open_one_at_a_time(page, width):
    page.set_viewport_size({"width": width, "height": 780})
    page.reload()
    search = page.get_by_role("button", name="Search", exact=True)
    menu = page.get_by_role("button", name="Menu", exact=True)
    search.press("Enter")
    box = page.get_by_role("searchbox")
    assert box.evaluate("el => el === document.activeElement")
    assert not page.get_by_role("button", name="Sign out").is_visible()
    box.press("Escape")
    assert not box.is_visible() and search.get_attribute("aria-expanded") == "false"
    menu.click()
    assert page.get_by_role("button", name="Sign out").is_visible()
    assert page.locator(".who-name").is_visible() and not box.is_visible()
    assert _height(page.get_by_role("button", name="Sign out")) >= 44
    _no_side_scroll(page)


@pytest.mark.parametrize("width", [360, 390])
def test_phone_settings_sections_open_from_a_menu(page, width):
    page.set_viewport_size({"width": width, "height": 780})
    page.reload()
    settings = page.get_by_role("navigation", name="Settings")
    pick = settings.get_by_role("button", name="Notifications")
    assert _height(pick) >= 44 and not settings.get_by_role("link", name="SSH keys").is_visible()
    pick.click()
    links = settings.get_by_role("link")
    assert links.count() == 8 and all(_height(a) >= 44 for a in links.all())
    pick.click()
    assert not settings.get_by_role("link", name="SSH keys").is_visible()


def test_desktop_header_and_settings_list_are_unchanged(page):
    assert not page.get_by_role("button", name="Menu", exact=True).is_visible()
    assert not page.locator(".settings-pick").is_visible()
    assert page.get_by_role("searchbox").is_visible()
    assert page.get_by_role("button", name="Sign out").is_visible()
    links = page.get_by_role("navigation", name="Settings").get_by_role("link")
    assert links.count() == 8 and links.first.is_visible()
    _no_side_scroll(page)
