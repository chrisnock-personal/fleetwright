"""Browser tests: the compliance report (#94) on a desktop and a phone, its CSV and print view.

Same server and sample data as test_notifications_ui.py; no Postgres.
"""

import csv
import io

import test_notifications_ui as ui

base_url, page = ui.base_url, ui.page


def open_report(page, base_url, width=1100):
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base_url}/compliance")


def test_report_lists_every_host_with_one_status(page, base_url):
    open_report(page, base_url)
    assert page.get_by_role("link", name="Reports").get_attribute("aria-current") == "page"
    rows = page.locator(".report-table tbody tr").all_inner_texts()
    assert [r.split("\t")[0] for r in rows] == ["web-07", "new-worker-with-a-rather-long-name-01", "db-02", "app-01"]
    for row, status in zip(rows, ["Overdue 9 d", "Unknown", "Held (pinned)", "Patched"]):
        assert status in row
    assert page.locator(".report-tile").all_inner_texts()[0].split() == ["1", "overdue"]
    page.get_by_label("Overdue after").select_option("90")
    page.wait_for_url("**days=90")
    assert "Due" in page.locator(".report-table tbody").inner_text()


def test_export_csv_downloads_the_same_hosts(page, base_url):
    open_report(page, base_url)
    with page.expect_download() as got:
        page.get_by_role("link", name="Export CSV").click()
    assert got.value.suggested_filename.startswith("compliance-")
    rows = list(csv.DictReader(io.StringIO(got.value.path().read_text())))
    assert [r["Host"] for r in rows][0] == "web-07" and len(rows) == 4
    assert rows[0]["Days overdue"] == "9"


def test_export_pdf_prints_without_the_controls(page, base_url):
    open_report(page, base_url)
    page.evaluate("() => { window.printed = 0; window.print = () => window.printed++; }")
    page.get_by_role("button", name="Export PDF").click()
    assert page.evaluate("() => window.printed") == 1
    page.emulate_media(media="print")
    assert not page.locator("header.top").is_visible()
    assert not page.get_by_role("button", name="Export PDF").is_visible()
    assert page.locator(".report-table").is_visible()
    assert page.pdf()[:4] == b"%PDF"


def test_report_fits_a_390px_phone(page, base_url):
    open_report(page, base_url, width=390)
    assert page.evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
    assert page.get_by_role("link", name="Export CSV").is_visible()
