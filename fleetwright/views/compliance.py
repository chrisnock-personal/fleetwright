"""Reports: the fleet compliance page and its CSV. Roles are checked by the action
(actions/compliance.py), not here."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response

from .. import db
from ..actions import compliance
from ..webcommon import render, who

router = APIRouter()


def csv_response(data: dict) -> Response:
    name = f"compliance-{data['generated_at']:%Y-%m-%d}.csv"
    return Response(compliance.to_csv(data), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/compliance", response_class=HTMLResponse)
async def page(request: Request, group: str = "", days: int = compliance.DEFAULT_DAYS):
    data = await compliance.report(who(request), group=group, days=days)
    return render(request, "compliance.html", r=data, statuses=compliance.STATUSES,
                  days_choices=compliance.DAYS_CHOICES,
                  groups=await db.fetch("SELECT id, name FROM groups ORDER BY name"))


@router.get("/compliance.csv")
async def download(request: Request, group: str = "", days: int = compliance.DEFAULT_DAYS):
    return csv_response(await compliance.report(who(request), group=group, days=days))
