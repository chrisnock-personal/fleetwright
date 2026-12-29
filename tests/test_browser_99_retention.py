"""Browser checks for #99: the Retention card on Settings > Backups. The real template is
rendered with sample data and opened in Chromium with the real stylesheet; no server, database
or network is used. Screenshots are written to the folder in FW_SHOTS when it is set. Skipped
when Playwright or a Chromium build is not available.
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_browser_95 import open_html, sideways_overflow  # noqa: E402
from test_templates import page  # noqa: E402

sync_api = pytest.importorskip("playwright.sync_api")

WIDTHS = [360, 390, 1280]
SHOTS = Path(os.environ["FW_SHOTS"]) if os.environ.get("FW_SHOTS") else None
GIB = 1024 ** 3


def shot(pg, name):
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
        pg.screenshot(path=str(SHOTS / name), full_page=True)


def backups_ctx(max_gb=20, used_gb=12.4):
    return dict(name="settings_backups.html", section="backups", status=None,
                key_status={"unreadable": False, "key_changed": False, "reencrypted": 0},
                previous=None, retention={"days": 90, "max_gb": max_gb, "used_bytes": int(used_gb * GIB)})


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:
            pytest.skip(f"Chromium cannot launch: {exc}")
        yield b
        b.close()


@pytest.mark.parametrize("width", WIDTHS)
def test_retention_card_fits_and_has_both_limits_and_a_save_button(browser, tmp_path, width):
    ctx, pg = open_html(browser, tmp_path, page("admin", **backups_ctx()), width)
    try:
        assert pg.locator("#retention h2").inner_text() == "Retention"
        assert pg.locator("#r-age").input_value() == "90"
        assert pg.locator("#r-size").input_value() == "20"
        assert pg.get_by_role("button", name="Save retention").is_visible()
        box = pg.locator("#retention").bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= width + 0.5
        assert sideways_overflow(pg) <= 0
        shot(pg, f"backups-retention-{width}.png")
    finally:
        ctx.close()


@pytest.mark.parametrize("width", WIDTHS)
def test_the_card_posts_both_fields_to_the_retention_route(browser, tmp_path, width):
    ctx, pg = open_html(browser, tmp_path, page("admin", **backups_ctx()), width)
    try:
        form = pg.locator("form#retention")
        assert form.get_attribute("method") == "post"
        assert form.get_attribute("action") == "/settings/backups/retention"
        assert pg.locator('#retention input[name="days"]').count() == 1
        assert pg.locator('#retention input[name="max_gb"]').count() == 1
    finally:
        ctx.close()


def test_usage_reads_against_the_size_limit_when_one_is_set(browser, tmp_path):
    ctx, pg = open_html(browser, tmp_path, page("admin", **backups_ctx(max_gb=20, used_gb=12.4)), 1280)
    try:
        text = pg.locator("#retention .ret-now small").inner_text()
        assert "Now using 12.4 GB of 20 GB" in text
        assert "oldest deleted first when full" in text
    finally:
        ctx.close()


def test_usage_says_nothing_is_deleted_for_size_when_no_limit_is_set(browser, tmp_path):
    ctx, pg = open_html(browser, tmp_path, page("admin", **backups_ctx(max_gb=None, used_gb=3)), 390)
    try:
        assert pg.locator("#r-size").input_value() == ""
        assert pg.locator("#r-size").get_attribute("placeholder") == "No limit"
        text = pg.locator("#retention .ret-now small").inner_text()
        assert "Now using 3.0 GB" in text
        assert "nothing is deleted for size" in text
    finally:
        ctx.close()
