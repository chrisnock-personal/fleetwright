"""Browser test for the pre-flight before installing updates (#93), at desktop and phone widths."""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

import test_notifications_ui as ui

SERVER = Path(__file__).with_name("preflight_server.py")


@pytest.fixture(scope="module")
def base_url():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([sys.executable, str(SERVER), str(port)], cwd=ui.ROOT,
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


page = ui.page


def _open(page, base_url, sample, width):
    page.set_viewport_size({"width": width, "height": 800})
    assert page.request.get(f"{base_url}/__test/preflight/{sample}").ok
    page.goto(f"{base_url}/preflight/{sample}")


def _fits(page, width, shot):
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    # Nothing is cut off inside a box of its own either.
    assert page.evaluate("""() => [...document.querySelectorAll('.preflight *')]
        .filter(e => e.tagName !== 'SELECT' && e.getBoundingClientRect().right > window.innerWidth).length""") == 0
    if os.environ.get("SHOTS"):
        page.screenshot(path=Path(os.environ["SHOTS"]) / f"preflight-{shot}-{width}.png", full_page=True)


def _started(page, base_url):
    return json.loads(page.request.get(f"{base_url}/__test/started").text())


@pytest.mark.parametrize("width", [1280, 390, 360])
def test_failed_disk_is_skipped_and_a_held_lock_only_warns(page, base_url, width):
    _open(page, base_url, "answered", width)
    assert page.get_by_role("heading", name="Pre-flight: web-tier, 12 hosts").is_visible()
    assert page.get_by_text("web-07: /var has 812 MB free, needs 2048 MB").is_visible()
    assert page.get_by_text("on web-03 (unattended-upgr, pid 2214)").is_visible()
    assert page.get_by_text("11 of 12 (web-07 skipped; web-03 runs, lock noted in the log)").is_visible()
    assert page.get_by_label("Reboot after").input_value() == "never"
    _fits(page, width, "answered")
    page.get_by_role("button", name="Start with 11 hosts").click()
    page.wait_for_url("**/runs/1")
    [run] = _started(page, base_url)
    assert run["target"] == {"hosts": [1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12]}
    assert run["reboot"] == "never" and run["title"] == "Security updates"


@pytest.mark.parametrize("width", [1280, 390, 360])
def test_start_is_off_while_hosts_are_still_answering(page, base_url, width):
    _open(page, base_url, "checking", width)
    assert page.get_by_role("button", name="Start with 0 hosts").is_disabled()
    assert page.get_by_text("Start is off until every host has an answer.").is_visible()
    assert page.get_by_text("Checking… 7 of 12").first.is_visible()
    _fits(page, width, "checking")


@pytest.mark.parametrize("width", [1280, 390, 360])
def test_an_unchecked_host_is_left_out_unless_ticked(page, base_url, width):
    name = "web-12-with-a-rather-long-host-name.internal"
    _open(page, base_url, "unchecked", width)
    box = page.get_by_label(f"Start {name} without the check")
    assert not box.is_checked()
    assert page.get_by_role("button", name="Start with 10 hosts").is_enabled()
    _fits(page, width, "unchecked")
    box.check()
    page.get_by_label("Reboot after").select_option("if_needed")
    page.get_by_role("button", name="Start with 11 hosts").click()
    page.wait_for_url("**/runs/1")
    [run] = _started(page, base_url)
    assert 12 in run["target"]["hosts"] and 7 not in run["target"]["hosts"]
    assert run["reboot"] == "if_needed"


def test_recheck_and_cancel(page, base_url):
    _open(page, base_url, "answered", 390)
    page.get_by_role("button", name="Re-check").click()
    page.wait_for_url("**/preflight/again")
    page.get_by_role("button", name="Cancel").click()
    page.wait_for_url("**/hosts")
    assert _started(page, base_url) == []
