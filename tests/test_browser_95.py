"""Browser checks for #95: the inline cancel confirm on Schedules, and the Overview and
Schedules screens fitting a 390 px phone with no sideways scroll.

The real templates are rendered (as in test_templates.py), written to a temp folder,
and opened in Chromium with the real stylesheet. No server, database or network is used.
Skipped when Playwright or a Chromium build is not available.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_templates import overview_ctx, page, schedules_ctx  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CSS = ROOT / "fleetwright" / "static" / "fleetwright.css"

sync_api = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # no Chromium installed here
            pytest.skip(f"Chromium cannot launch: {exc}")
        yield b
        b.close()


def open_html(browser, tmp_path, html, width=None):
    """Write the rendered page next to the real CSS and open it; block any outside request."""
    html = html.replace('href="/static/fleetwright.css"', f'href="{CSS.as_uri()}"')
    html = html.replace('<link href="https://fonts.googleapis.com', '<link data-x="https://fonts.googleapis.com')
    f = tmp_path / "page.html"
    f.write_text(html, encoding="utf-8")
    ctx = browser.new_context(viewport={"width": width or 1100, "height": 900})
    ctx.route("**/*", lambda route: route.continue_() if route.request.url.startswith("file:")
              else route.abort())
    pg = ctx.new_page()
    pg.goto(f.as_uri())
    return ctx, pg


def sideways_overflow(pg):
    return pg.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")


# --- cancel confirm (Schedules) -------------------------------------------------

def test_cancel_confirm_names_the_install_and_keep_closes_it(browser, tmp_path):
    ctx, pg = open_html(browser, tmp_path, page("operator", **schedules_ctx()))
    try:
        pg.locator("details.inline-confirm > summary").click()
        box = pg.locator("details.inline-confirm .confirm-box")
        assert box.is_visible()
        assert "Cancel the 02:00 install for Nightly?" in box.inner_text()
        pg.get_by_role("button", name="Keep the install").click()
        assert pg.locator("details.inline-confirm").evaluate("d => d.open") is False
    finally:
        ctx.close()


def test_cancel_confirm_escape_keeps_it_open_then_closes(browser, tmp_path):
    ctx, pg = open_html(browser, tmp_path, page("operator", **schedules_ctx()))
    try:
        pg.locator("details.inline-confirm > summary").click()
        pg.get_by_role("button", name="Keep the install").focus()
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(300)
        assert pg.locator("details.inline-confirm").evaluate("d => d.open") is False
    finally:
        ctx.close()


def test_cancel_confirm_focuses_keep_on_open_and_uses_no_window_confirm(browser, tmp_path):
    ctx, pg = open_html(browser, tmp_path, page("operator", **schedules_ctx()))
    dialogs = []
    pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    try:
        pg.locator("details.inline-confirm > summary").click()
        pg.wait_for_timeout(300)  # the toggle handler runs after the event
        focused = pg.evaluate("() => document.activeElement && document.activeElement.textContent.trim()")
        assert focused == "Keep the install"
        assert dialogs == []
    finally:
        ctx.close()


# --- 390 px screens -------------------------------------------------------------

def test_overview_fits_390px_without_sideways_scroll(browser, tmp_path):
    ctx, pg = open_html(browser, tmp_path, page("operator", **overview_ctx()), width=390)
    try:
        assert sideways_overflow(pg) == 0
    finally:
        ctx.close()


def test_schedules_fits_390px_without_sideways_scroll(browser, tmp_path):
    ctx, pg = open_html(browser, tmp_path, page("operator", **schedules_ctx()), width=390)
    try:
        assert sideways_overflow(pg) == 0
    finally:
        ctx.close()
