"""Browser checks for #117: Once / Repeating on "Schedule an install", and the Remove confirm
on Schedules. The real templates are rendered with sample data and opened in Chromium with the
real stylesheet; no server, database or network is used. Screenshots are written to the folder in
FW_SHOTS when it is set. Skipped when Playwright or a Chromium build is not available.
"""

import os
from datetime import time as dtime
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


# --- #117 review: the preview follows the fields; a repeat's hosts can be seen and removed ----

@pytest.mark.parametrize("width", WIDTHS)
def test_next_runs_follow_the_days_time_and_length_before_saving(browser, tmp_path, width):
    ctx, pg = open_html(browser, tmp_path, page("operator", **book_ctx(sample_book_form(when="repeat"))), width)
    try:
        pg.get_by_label("Repeating", exact=True).check()
        pg.locator('[name="weekdays"][value="1"]').uncheck()   # Tue off
        pg.locator('[name="weekdays"][value="3"]').check()     # Thu on
        pg.locator("#at_time").fill("18:30")
        pg.locator("#window_minutes").select_option("240")       # 4 hours
        items = pg.locator("#preview-list li").all_inner_texts()
        assert len(items) == 3, items
        for text in items:
            assert text.startswith("Thu "), text
            assert ", 18:30–22:30" in text, text
        assert not pg.locator("#preview-empty").is_visible()
        shot(pg, f"book-preview-{width}.png")

        pg.get_by_label("Every month", exact=True).check()     # monthly runs on day 1
        days = pg.locator("#preview-list li").all_inner_texts()
        assert len(days) == 3 and all(" 01 " in t for t in days), days

        pg.get_by_label("Every week", exact=True).check()
        for w in ["0", "1", "2", "3", "4", "5", "6"]:
            pg.locator(f'[name="weekdays"][value="{w}"]').uncheck()
        assert pg.locator("#preview-list li").count() == 0
        assert pg.locator("#preview-empty").is_visible()
        assert sideways_overflow(pg) <= 0
    finally:
        ctx.close()


@pytest.mark.parametrize("width", WIDTHS)
def test_repeat_fields_are_spaced_and_preview_bullets_sit_inside_the_box(browser, tmp_path, width):
    ctx, pg = open_html(browser, tmp_path, page("operator", **book_ctx(sample_book_form(when="repeat"))), width)
    try:
        repeats = pg.locator("fieldset").filter(has=pg.locator("legend", has_text="Repeats")).first.bounding_box()
        days = pg.locator("fieldset").filter(has=pg.locator("legend", has_text="On these days")).first.bounding_box()
        assert days["y"] - (repeats["y"] + repeats["height"]) >= 12
        box = pg.locator(".preview").first.bounding_box()
        for li in pg.locator("#preview-list li").all():
            assert li.bounding_box()["x"] >= box["x"]
        assert sideways_overflow(pg) <= 0
    finally:
        ctx.close()


def policy_ctx(**over):
    p = {"id": 9, "name": "Tue DB hosts", "enabled": True,
         "selection": {"mode": "kinds", "kinds": ["security"], "min_severity": "", "include": [], "exclude": []},
         "target": {"all": False, "hosts": [1, 2], "groups": [], "tags": [], "exclude_tags": []},
         "repeat": "weekly", "weekdays": [1], "monthday": 1, "at_time": dtime(2, 0),
         "window_minutes": 120, "max_hours": 4, "batch_size": 1, "batch_percent": 0, "canary": False,
         "max_failures": 2, "reboot": "if_needed"}
    p.update(over)
    return dict(name="policy.html", p=p, groups=[], tags=[], weekdays=["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
                host_rows=[{"id": 1, "name": "db-1"}, {"id": 2, "name": "db-2"}], errors=[], runs=[],
                preview={"updates": 0, "affected": 0, "hosts": 2, "reboot_hosts": 0}, severities=["low", "critical"],
                kinds=["security", "kernel"])


@pytest.mark.parametrize("width", WIDTHS)
def test_a_repeat_shows_its_hosts_and_unticking_one_removes_it(browser, tmp_path, width):
    ctx, pg = open_html(browser, tmp_path, page("operator", **policy_ctx()), width)
    try:
        assert pg.get_by_label("db-1", exact=True).is_checked()
        assert pg.get_by_label("db-2", exact=True).is_checked()
        assert pg.locator('input[type="hidden"][name="hosts"]').count() == 0
        shot(pg, f"policy-hosts-{width}.png")
        pg.get_by_label("db-2", exact=True).uncheck()
        posted = pg.evaluate("() => Array.from(new FormData(document.querySelector('form[action=\"/schedules/policies/save\"]')).getAll('hosts'))")
        assert posted == ["1"]
        assert sideways_overflow(pg) <= 0
    finally:
        ctx.close()
