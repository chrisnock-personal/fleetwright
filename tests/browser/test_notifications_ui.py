"""Browser tests: the notifications page tells the person when a stored password is removed.

They drive the real pages in Chromium against tests/browser/notifications_server.py (sample
data, in-memory store). One command, from the repo root:

    python3 -m pytest -q tests/browser

Chromium: Playwright's own build (`python3 -m playwright install chromium`), or set
FLEETWRIGHT_CHROMIUM to a Chromium executable to use that instead.
"""

import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

playwright_sync = pytest.importorskip("playwright.sync_api")

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "tests" / "browser" / "notifications_server.py"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def base_url():
    port = _free_port()
    proc = subprocess.Popen([sys.executable, str(SERVER), str(port)], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(f"{url}/login", timeout=1)
            break
        except Exception:
            time.sleep(0.1)
    yield url
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture
def page(base_url):
    launch = {"headless": True}
    if os.environ.get("FLEETWRIGHT_CHROMIUM"):
        launch["executable_path"] = os.environ["FLEETWRIGHT_CHROMIUM"]
    with playwright_sync.sync_playwright() as p:
        browser = p.chromium.launch(**launch)
        ctx = browser.new_context(viewport={"width": 1280, "height": 900})
        pg = ctx.new_page()
        urllib.request.urlopen(f"{base_url}/__test/reset", timeout=5).read()
        pg.goto(f"{base_url}/__test/sign-in")  # sample admin signed in, lands on Notifications
        pg.wait_for_load_state()
        yield pg
        browser.close()


def _edit_form(page, channel_name: str):
    chan = page.locator(".chan", has_text=channel_name)
    chan.locator("summary", has_text="Edit").click()
    return chan.locator('form[action="/settings/notifications"]')


def test_form_explains_that_changing_the_server_removes_the_password(page):
    form = _edit_form(page, "Ops email")
    help_text = form.locator(".help", has_text="Stored encrypted")
    assert "Changing the SMTP server, port or security removes the stored one, so enter it again." in help_text.inner_text()
    password = form.locator('input[name="secret"]')
    assert password.get_attribute("placeholder") == "unchanged"


def test_changing_the_port_removes_the_password_and_says_so(page):
    form = _edit_form(page, "Ops email")
    form.locator('input[name="port"]').fill("465")
    form.get_by_role("button", name="Save").click()
    page.wait_for_load_state()
    flash = page.locator(".flash").first
    assert "The stored password was removed because the server, port, security or address changed." in flash.inner_text()
    # Reloaded: the password field no longer says a password is kept.
    form = _edit_form(page, "Ops email")
    assert form.locator('input[name="secret"]').get_attribute("placeholder") == ""


def test_unchanged_server_keeps_the_password_and_shows_no_removal_message(page):
    form = _edit_form(page, "Ops email")
    form.locator('input[name="to"]').fill("oncall@example.net")
    form.get_by_role("button", name="Save").click()
    page.wait_for_load_state()
    flash = page.locator(".flash")
    assert flash.count() == 0 or "stored password was removed" not in flash.first.inner_text()
    form = _edit_form(page, "Ops email")
    assert form.locator('input[name="secret"]').get_attribute("placeholder") == "unchanged"


@pytest.mark.parametrize("width", [1280, 390, 360])
def test_days_before_a_reboot_notice(page, width):
    """#96: the wait is set on this page, and the event can be ticked on a channel."""
    page.set_viewport_size({"width": width, "height": 800})
    days = page.get_by_label("Days before notice")
    assert days.input_value() == "7"
    form = page.locator("form", has=days)
    days.fill("900")
    form.get_by_role("button", name="Save").click()
    assert page.get_by_text("1 to 365").is_visible()
    days.fill("14")
    form.get_by_role("button", name="Save").click()
    assert page.get_by_text("Saved.").is_visible()
    assert days.input_value() == "14"
    assert page.get_by_label("A host has needed a reboot for several days").count() == 3  # two channels, one new
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    if os.environ.get("SHOTS"):
        page.screenshot(path=Path(os.environ["SHOTS"]) / f"reboot-{width}.png", full_page=True)
