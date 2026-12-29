"""Browser test for a group's health check (#92), at desktop and phone widths.

Uses the same server and fixtures as the notifications tests; "Run check now"
really asks that server's own sign-in page.
"""

import os
from pathlib import Path

import pytest

import test_notifications_ui as ui

base_url, page = ui.base_url, ui.page


@pytest.mark.parametrize("width", [1280, 390, 360])
def test_set_try_and_save_a_health_check(page, base_url, width):
    page.set_viewport_size({"width": width, "height": 800})
    page.goto(f"{base_url}/settings/groups")
    link = page.get_by_role("link", name="Health check for web-tier")
    assert link.is_visible()
    box = link.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= width
    link.click()
    assert page.get_by_text("No run has used this check yet.").is_visible()

    page.get_by_label("URL").fill(f"{base_url}/login")
    page.get_by_role("button", name="Run check now").click()
    assert page.get_by_role("heading", name="Check just now: 1 / 1 passed").is_visible()
    # Trying it keeps what was typed and saves nothing.
    assert page.get_by_label("URL").input_value() == f"{base_url}/login"
    page.goto(f"{base_url}/settings/groups/1/patching")
    assert page.get_by_label("URL").input_value() == ""

    page.get_by_label("URL").fill("ftp://nope")
    page.get_by_role("button", name="Save").click()
    assert page.get_by_text("must start with http").is_visible()

    page.get_by_label("URL").fill("https://app.example.net/a/rather/long/health/check/address/for/the/web/tier")
    page.get_by_label("Retries").fill("5")
    page.get_by_label("Stop the batch if the check fails").uncheck()
    page.get_by_label("Retries").press("Enter")  # Enter saves; it doesn't run the check
    assert page.get_by_text("Saved.").is_visible()
    assert page.get_by_label("Retries").input_value() == "5"
    assert not page.get_by_label("Stop the batch if the check fails").is_checked()
    assert page.get_by_text("12 / 12").is_visible()
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    if os.environ.get("SHOTS"):
        page.screenshot(path=Path(os.environ["SHOTS"]) / f"health-{width}.png", full_page=True)


@pytest.mark.parametrize("width", [1280, 390, 360])
def test_service_name_sits_under_the_url(page, base_url, width):
    page.set_viewport_size({"width": width, "height": 800})
    page.goto(f"{base_url}/settings/groups/1/patching")
    service = page.get_by_label("Service name")
    assert service.is_visible()
    assert service.bounding_box()["y"] > page.get_by_label("URL").bounding_box()["y"]
    box = service.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= width

    service.fill("nginx -x")  # a space and a dash at the start are refused, before anything is saved
    page.get_by_role("button", name="Save").click()
    assert page.get_by_text("Service name: letters, digits").is_visible()
    page.goto(f"{base_url}/settings/groups/1/patching")
    assert page.get_by_label("Service name").input_value() == ""

    page.get_by_label("Service name").fill("nginx")
    page.get_by_role("button", name="Save").click()
    assert page.get_by_text("Saved.").is_visible()
    page.goto(f"{base_url}/settings/groups/1/patching")
    assert page.get_by_label("Service name").input_value() == "nginx"
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    if os.environ.get("SHOTS"):
        page.screenshot(path=Path(os.environ["SHOTS"]) / f"service-name-{width}.png", full_page=True)
