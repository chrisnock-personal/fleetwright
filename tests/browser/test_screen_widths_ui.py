"""Browser tests: screens with no earlier real browser check fit a phone and a desktop.

Each page is opened at 360, 390 and 1280 px against the same sample server as
test_notifications_ui.py. Checks: the heading is visible, there is no sideways
scroll, and the page raises no JavaScript errors.

    python3 -m pytest -q tests/browser
"""

import test_notifications_ui as ui

base_url, page = ui.base_url, ui.page

SCREENS = [
    ("/hosts", "Hosts"),
    ("/runs", "Runs"),
    ("/settings/agents", "Agents"),
    ("/settings/audit", "Audit log"),
    ("/settings/backups", "Backups"),
    ("/settings/https", "HTTPS"),
    ("/settings/keys", "SSH keys"),
]


def _overflow(page):
    return page.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")


def test_uncovered_screens_fit_each_width(page, base_url):
    from playwright.sync_api import expect

    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    for width in (360, 390, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        for path, heading in SCREENS:
            page.goto(f"{base_url}{path}")
            expect(page.locator("h1", has_text=heading).first).to_be_visible()
            assert _overflow(page) <= 0, (path, width)
        # A host detail page, reached from the list.
        page.goto(f"{base_url}/hosts")
        page.locator("a[href^='/hosts/']").first.click()
        expect(page.locator("h1.hostname")).to_be_visible()
        assert _overflow(page) <= 0, ("host detail", width)
    assert errors == [], errors
