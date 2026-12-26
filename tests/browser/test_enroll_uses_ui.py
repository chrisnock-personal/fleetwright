"""Browser test: the agents page refuses a use limit that isn't a whole number of 1 or more.

Drives the real page in Chromium against tests/browser/notifications_server.py (sample data,
in-memory store). A refused limit shows the message and creates no token; a valid one creates it.

    python3 -m pytest -q tests/browser/test_enroll_uses_ui.py
"""

import json
import urllib.request

import pytest

import test_notifications_ui as notifications
from test_notifications_ui import playwright_sync

# The shared server fixture, bound as a plain name so the tests below can take it as a parameter.
base_url = notifications.base_url


@pytest.fixture
def page(base_url):
    with playwright_sync.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as e:  # no Chromium installed here
            pytest.skip(f"no Chromium: {e}")
        ctx = browser.new_context()
        pg = ctx.new_page()
        urllib.request.urlopen(f"{base_url}/__test/reset", timeout=5).read()
        pg.goto(f"{base_url}/__test/sign-in-agents")
        pg.wait_for_selector("form[action='/settings/agents'] button[type=submit]")
        yield pg
        browser.close()


def token_count(base_url):
    with urllib.request.urlopen(f"{base_url}/__test/enroll-tokens", timeout=5) as r:
        return json.load(r)["count"]


@pytest.mark.parametrize("uses", ["0", "-1", "five", "1.0"])
def test_a_refused_use_limit_is_shown_and_no_token_is_made(page, base_url, uses):
    page.fill("#label", "Sample rollout")
    page.fill("#uses", uses)
    page.click("form[action='/settings/agents'] button[type=submit]")
    page.wait_for_load_state()
    assert "Uses must be a whole number of 1 or more" in page.content()
    assert token_count(base_url) == 0


def test_a_whole_number_creates_the_token(page, base_url):
    page.fill("#label", "Sample rollout")
    page.fill("#uses", "3")
    page.click("form[action='/settings/agents'] button[type=submit]")
    page.wait_for_load_state()
    assert "Uses must be" not in page.content()
    assert token_count(base_url) == 1
