"""Route-level check for the run page filter (fleetwright issue 89, PR review): the counters link to the full page,
the refresh keeps the filter, and only the matching hosts are listed. Database calls are replaced with fakes."""
from fastapi import FastAPI
import asyncio

import httpx

from fleetwright import db
from fleetwright.actions import runs as run_actions
from fleetwright.views import runs


def _page(monkeypatch):
    run = {"id": 7, "status": "done", "current_batch": 0, "canary": False, "target": "all", "name": "Run 7", "kind": "update", "created_at": None, "mode": "agent", "started_at": None, "finished_at": None, "scope": "all", "note": ""}
    tasks = [
        {"id": 1, "status": "done", "detail": None, "op": "upgrade", "started_at": None, "finished_at": None, "batch": 0,
         "name": "host-a", "host_id": 1, "mode": "agent", "changed": 0},
        {"id": 2, "status": "failed", "detail": "boom", "op": "upgrade", "started_at": None, "finished_at": None, "batch": 0,
         "name": "host-b", "host_id": 2, "mode": "agent", "changed": 0},
    ]
    batch_rows = [{"batch": 0, "n": 2, "ok": 1, "failed": 1, "running": 0, "skipped": 0, "waiting": 0, "queued": 0}]

    async def fake_fetch(sql, *args):
        if "GROUP BY batch" in sql:
            return batch_rows
        if "FROM tasks t JOIN hosts" in sql and "ORDER BY h.name" in sql:
            return tasks
        return []

    async def fake_fetchone(sql, *args):
        return None

    async def fake_fetchval(sql, *args):
        return 0

    async def fake_get_run(principal, run_id):
        return run

    async def fake_target(run):
        return "all hosts"

    monkeypatch.setattr(db, "fetch", fake_fetch)
    monkeypatch.setattr(db, "fetchone", fake_fetchone)
    monkeypatch.setattr(db, "fetchval", fake_fetchval)
    monkeypatch.setattr(run_actions, "get_run", fake_get_run)
    monkeypatch.setattr(runs, "_target_text", fake_target)

    app = FastAPI()

    @app.middleware("http")
    async def as_admin(request, call_next):
        request.state.user = {"id": 1, "name": "Owner", "role": "admin"}
        return await call_next(request)

    app.include_router(runs.router)
    return app


def get(app, path):
    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get(path)
    return asyncio.run(go())


def test_filtered_page_keeps_the_filter_in_refresh_and_lists_only_failed(monkeypatch):
    html = get(_page(monkeypatch), "/runs/7?status=failed").text
    assert "status=failed" in html.split('id="live"')[1].split(">")[0]  # the refresh source
    assert "host-b" in html and "host-a" not in html


def test_counter_links_go_to_the_full_page_and_clear_when_active(monkeypatch):
    app = _page(monkeypatch)
    html = get(app, "/runs/7").text
    assert 'href="/runs/7?batch=0&amp;status=failed"' in html
    assert "/live?batch" not in html.split("factline")[1].split("</div>")[0]
    active = get(app, "/runs/7?status=failed").text
    assert 'href="/runs/7?batch=0"' in active  # clicking the active counter clears it


def test_unknown_status_shows_every_host(monkeypatch):
    html = get(_page(monkeypatch), "/runs/7?status=nope").text
    assert "host-a" in html and "host-b" in html
