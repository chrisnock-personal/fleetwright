"""Browser test: the policy editor keeps stored values that are not in its drop-downs (#100).

Drives the real page in Chromium against tests/browser/policy_server.py (sample data, in
memory): open the editor, press Save without touching the drop-downs, and check what was saved.

    python3 -m pytest -q tests/browser/test_policy_editor_ui.py
"""

import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

playwright_sync = pytest.importorskip("playwright.sync_api")

from test_notifications_ui import ROOT, _free_port  # noqa: E402

SERVER = Path(__file__).with_name("policy_server.py")


def _get(url: str):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.read()


@pytest.fixture(scope="module")
def policy_url():
    port = _free_port()
    proc = subprocess.Popen([sys.executable, str(SERVER), str(port)], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            _get(f"{url}/login")
            break
        except Exception:
            time.sleep(0.1)
    yield url
    proc.terminate()
    proc.wait(timeout=10)


@pytest.mark.parametrize("repeat", ["daily", "asap"])
def test_saving_keeps_values_outside_the_drop_downs(policy_url, repeat):
    stored = {"max_hours": 3, "window_minutes": 90, "max_failures": 4}
    _get(f"{policy_url}/__test/policy?repeat={repeat}&" + "&".join(f"{k}={v}" for k, v in stored.items()))
    launch = {"headless": True}
    if os.environ.get("FLEETWRIGHT_CHROMIUM"):
        launch["executable_path"] = os.environ["FLEETWRIGHT_CHROMIUM"]
    with playwright_sync.sync_playwright() as p:
        browser = p.chromium.launch(**launch)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.goto(f"{policy_url}/__test/sign-in")
        page.goto(f"{policy_url}/schedules/policies/7")
        for name, value in stored.items():
            assert page.input_value(f"#{name}") == str(value)
        with page.expect_navigation():
            page.click("form[action='/schedules/policies/save'] button[type=submit]")
        assert "Saved." in page.content()
        for name, value in stored.items():  # the reopened editor still shows them
            assert page.input_value(f"#{name}") == str(value)
        browser.close()
    assert json.loads(_get(f"{policy_url}/__test/saved-policy")) == {"saves": 1, **stored}
