"""Browser checks for #117: Once / Repeating on "Schedule an install", and the Remove confirm
on Schedules. The real templates are rendered with sample data and opened in Chromium with the
real stylesheet; no server, database or network is used. Screenshots are written to the folder in
FW_SHOTS when it is set. Skipped when Playwright or a Chromium build is not available.
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_browser_95 import open_html, sideways_overflow  # noqa: E402
from test_repeat_window import book_ctx, policy  # noqa: E402
from test_templates import page, schedules_ctx  # noqa: E402

sync_api = pytest.importorskip("playwright.sync_api")

WIDTHS = [360, 390, 1280]
SHOTS = Path(os.environ["FW_SHOTS"]) if os.environ.get("FW_SHOTS") else None


def shot(pg, name):
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
        pg.screenshot(path=str(SHOTS / name), full_page=True)


def sample_book_form(**over):
    form = dict(when="once", repeat="weekly", weekdays=["1"], at_time="02:00", window_minutes="120",
                window_start="2027-01-05T02:00", window_end="2027-01-05T04:00", on_window_close="finish_started",
                batch_size="1", reboot="if_needed", title="Tue DB hosts",
                preview=["Tue 05 Jan 2027, 02:00–04:00", "Tue 12 Jan 2027, 02:00–04:00",
                         "Tue 19 Jan 2027, 02:00–04:00"])
    form.update(over)
    return form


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
def test_once_shows_the_window_and_repeating_shows_the_days(browser, tmp_path, width):
    ctx, pg = open_html(browser, tmp_path, page("operator", **book_ctx(sample_book_form(when="once"))), width)
    try:
        assert pg.locator("#window_start").is_visible()
        assert not pg.locator('[name="weekdays"]').first.is_visible()
        shot(pg, f"book-once-{width}.png")

        pg.get_by_label("Repeating", exact=True).check()
        assert pg.locator('[name="weekdays"]').first.is_visible()
        assert pg.locator("#at_time").is_visible()
        assert not pg.locator("#window_start").is_visible()
        assert pg.get_by_text("Next 3 runs").is_visible()
        assert pg.get_by_role("button", name="Save repeating window").is_visible()
        assert not pg.get_by_role("button", name="Book install").is_visible()
        assert sideways_overflow(pg) <= 0
        shot(pg, f"book-repeating-{width}.png")
    finally:
        ctx.close()


@pytest.mark.parametrize("width", WIDTHS)
def test_remove_asks_inline_and_keep_closes_it(browser, tmp_path, width):
    ctx, pg = open_html(browser, tmp_path,
                        page("operator", **dict(schedules_ctx(), policies=[policy()])), width)
    try:
        pg.locator("details.inline-confirm > summary").first.click()
        box = pg.locator("details.inline-confirm .confirm-box").first
        assert box.is_visible()
        assert "It won't run again" in box.inner_text()
        assert sideways_overflow(pg) <= 0
        shot(pg, f"schedules-remove-{width}.png")
        box.get_by_role("button", name="Keep it").click()
        assert not box.is_visible()
    finally:
        ctx.close()
