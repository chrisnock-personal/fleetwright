"""
web.py
~~~~~~
The dashboard and the agent gateway, in one FastAPI app:

    uvicorn fleetwright.web:app --host 0.0.0.0 --port 8080

Everyone signs in. Admins manage keys, users and settings; operators run
updates and edit schedules; viewers look. The first visit with no
accounts asks for the setup code printed in the web logs and kept in Postgres,
so every web process accepts the same one.
"""

from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from . import config, db, gateway, security
from .actions import admin as admin_actions
from .actions.core import ActionError
from .api import api
from .views import compliance as compliance_views
from .views import hosts as hosts_views
from .views import runs as runs_views
from .views import schedules as schedule_views
from .views import settings as settings_views
from .webcommon import flash, form_data, redirect, render, who

log = logging.getLogger("fleetwright.web")

# /api/v1 authenticates each request with an API token itself (api.py), never with the session.
OPEN_PATHS = ("/login", "/setup", "/welcome/", "/static/", "/agent/", "/agentless/", "/api/agent/",
              "/api/v1/", "/healthz")
SETUP_CODE_KEY = "setup_code"
FAILURE_LIMIT, FAILURE_WINDOW = 5, 15 * 60
# Failures for one email from every address together: a guesser spreading attempts over
# many addresses is still stopped, while one person's typos stay well under it.
ACCOUNT_FAILURE_LIMIT = 20


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    problem = security.secret_key_problem()
    if problem:
        raise SystemExit(problem)
    await db.open_pool(max_size=20)
    await db.migrate()
    security.KEY_STATUS = await security.rotate_secrets()
    if security.KEY_STATUS["reencrypted"]:
        log.warning("re-encrypted %d stored secrets under the current FLEETWRIGHT_SECRET_KEY; "
                    "FLEETWRIGHT_SECRET_KEY_PREVIOUS can be removed now", security.KEY_STATUS["reencrypted"])
    if security.key_problem():
        log.error(security.key_problem())
    bg = await gateway.startup()
    if not await db.fetchval("SELECT COUNT(*) FROM users"):
        await _the_setup_code()
    yield
    for t in bg:
        t.cancel()
    await db.close_pool()


app = FastAPI(title="FleetWright", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
app.include_router(gateway.router)
for module in (hosts_views, runs_views, schedule_views, settings_views,
               compliance_views):
    app.include_router(module.router)
app.mount("/api/v1", api)


@app.middleware("http")
async def sign_in_guard(request: Request, call_next):
    request.state.user = None
    path = request.url.path
    if path.startswith(OPEN_PATHS):
        return await call_next(request)
    if not await db.fetchval("SELECT EXISTS (SELECT 1 FROM users)"):
        return redirect("/setup")
    uid = request.session.get("uid")
    u = await db.fetchone("SELECT id, email, name, role, session_version FROM users WHERE id = %s",
                          uid) if uid else None
    # A session made before the user's last password set or sign-out has ended (#81).
    if not u or request.session.get("sv", 0) != u["session_version"]:
        request.session.pop("uid", None)
        request.session.pop("sv", None)
        nxt = path + (f"?{request.url.query}" if request.url.query else "")
        return redirect(f"/login?next={nxt}" if path != "/" else "/login")
    request.state.user = u
    return await call_next(request)


app.add_middleware(SessionMiddleware, secret_key=security.session_secret() if config.SECRET_KEY else "unset",
                   session_cookie="fleetwright_session", same_site="lax", https_only=config.SECURE_COOKIES,
                   max_age=14 * 24 * 3600)


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if request.url.path.startswith(("/api/", "/agent/", "/agentless/")):
        return PlainTextResponse(str(exc.detail), status_code=exc.status_code)
    return render(request, "error.html", http_status=exc.status_code, code=exc.status_code, message=exc.detail)


@app.exception_handler(ActionError)
async def action_refused(request: Request, exc: ActionError):
    """An action a page called refused (role, not found, invalid): the error page says why."""
    return render(request, "error.html", http_status=exc.status, code=exc.status, message=exc.message)


@app.exception_handler(RequestValidationError)
async def bad_request(request: Request, exc: RequestValidationError):
    """A malformed query string or path gets the normal error page, not FastAPI's JSON."""
    if request.url.path.startswith(("/api/", "/agent/", "/agentless/")):
        return PlainTextResponse("Bad request", status_code=400)
    return render(request, "error.html", http_status=400, code=400,
                  message="Part of that address isn't valid. Go back and try the link again.")


@app.get("/healthz")
async def healthz():
    await db.fetchval("SELECT 1")
    return {"ok": True, "agents_connected": len(gateway.connected)}


# ─── Signing in ─────────────────────────────────────────────────────────────

def _safe_next(target: str | None) -> str:
    if not target or not target.startswith("/") or target.startswith("//"):
        return "/"
    return target


def _sign_in(request: Request, user_id: int, session_version: int = 0) -> None:
    csrf = request.session.get("csrf")
    request.session.clear()
    request.session["uid"] = user_id
    request.session["sv"] = session_version
    if csrf:
        request.session["csrf"] = csrf


async def _throttled(key: str, limit: int = FAILURE_LIMIT) -> bool:
    """Recent failed sign-ins for this address/email, shared by every web process."""
    row = await db.fetchone(
        """SELECT COUNT(*) >= %s AS blocked FROM sign_in_failures
                  WHERE key = %s AND at > NOW() - make_interval(secs => %s)""",
        limit, key, FAILURE_WINDOW)
    return bool(row["blocked"])


async def _record_failure(key: str) -> None:
    await db.execute(
        """WITH pruned AS (DELETE FROM sign_in_failures
                           WHERE key = %s AND at < NOW() - make_interval(secs => %s))
           INSERT INTO sign_in_failures (key) VALUES (%s)""", key, FAILURE_WINDOW, key)


async def _clear_failures(key: str) -> None:
    await db.execute("DELETE FROM sign_in_failures WHERE key = %s", key)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: str = "/"):
    if not await db.fetchval("SELECT EXISTS (SELECT 1 FROM users)"):
        return redirect("/setup")
    return render(request, "login.html", email="", next=_safe_next(next), error=None)


@app.post("/login")
async def login(request: Request):
    form = await form_data(request)
    email = str(form.get("email", "")).strip().lower()
    nxt = _safe_next(form.get("next"))
    key = f"{request.client.host if request.client else ''}|{email}"
    account_key = f"*|{email}"   # no address is "*", so this never collides with a per-address key
    if await _throttled(key) or await _throttled(account_key, ACCOUNT_FAILURE_LIMIT):
        error = ("Too many attempts. Wait 15 minutes, or ask an admin for a setup link. "
                     "If you are the only admin, see Sole-admin recovery in the README.")
    else:
        row = await db.fetchone("SELECT id, password_hash, session_version FROM users WHERE email = %s", email)
        if security.check_password(row["password_hash"] if row else None, str(form.get("password", ""))) and row:
            await _clear_failures(key)
            await _clear_failures(account_key)
            await db.execute("UPDATE users SET last_login = NOW() WHERE id = %s", row["id"])
            _sign_in(request, row["id"], row["session_version"])
            return redirect(nxt)
        await _record_failure(key)
        await _record_failure(account_key)
        error = "That email and password don't match an account."
    return render(request, "login.html", email=email, next=nxt, error=error, http_status=401)


async def end_sessions(user_id: int) -> int:
    """End every sign-in session this person has, on every browser: the cookies are
    stateless, so this raises the version they must match. Returns the new version."""
    return await db.fetchval(
        "UPDATE users SET session_version = session_version + 1 WHERE id = %s RETURNING session_version", user_id)


@app.post("/logout")
async def logout(request: Request):
    await form_data(request)
    if request.state.user:
        # Signing out ends this session everywhere it was copied, and the person's
        # other sessions with it: a stolen cookie stops working too.
        await end_sessions(request.state.user["id"])
    request.session.clear()
    return redirect("/login")


def _new_setup_code() -> str:
    return "-".join(secrets.token_hex(3) for _ in range(3))


async def _the_setup_code() -> str:
    """The one-time first-admin code, shared through settings; empty once there are accounts."""
    row = await db.fetchone("SELECT value FROM settings WHERE key = %s", SETUP_CODE_KEY)
    if row:
        return row["value"]
    if await db.fetchval("SELECT EXISTS (SELECT 1 FROM users)"):
        return ""
    code = _new_setup_code()
    stored = await db.fetchval(
        """INSERT INTO settings (key, value)
           SELECT %s, %s WHERE NOT EXISTS (SELECT 1 FROM users)
           ON CONFLICT (key) DO NOTHING RETURNING value""", SETUP_CODE_KEY, code)
    if stored is None:
        # Another process added the code or the first admin while we were reading.
        row = await db.fetchone("SELECT value FROM settings WHERE key = %s", SETUP_CODE_KEY)
        stored = row["value"] if row else ""
    if stored:
        log.warning("First run: no accounts yet. Open the dashboard and enter this setup code "
                    "to create the first admin: %s", stored)
    return stored


async def _create_first_admin(name: str, email: str, password_hash: str) -> int | None:
    """Only one process can turn a setup code into the first admin, even if several see it."""
    async with db.transaction() as conn:
        await conn.execute("SELECT pg_advisory_xact_lock(42424243)")
        row = await (await conn.execute("SELECT EXISTS (SELECT 1 FROM users) AS any_user")).fetchone()
        if row["any_user"]:
            return None
        row = await (await conn.execute(
            """INSERT INTO users (email, name, role, password_hash, last_login)
               VALUES (lower(%s), %s, 'admin', %s, NOW()) RETURNING id""",
            (email, name, password_hash))).fetchone()
        return row["id"]


@app.get("/setup", response_class=HTMLResponse)
async def setup_page(request: Request):
    if await db.fetchval("SELECT EXISTS (SELECT 1 FROM users)"):
        return redirect("/login")
    await _the_setup_code()
    return render(request, "setup.html", form={}, error=None)


@app.post("/setup")
async def setup(request: Request):
    if await db.fetchval("SELECT EXISTS (SELECT 1 FROM users)"):
        return redirect("/login")
    form = await form_data(request)
    code = await _the_setup_code()
    if not code:
        return redirect("/login")        # someone else has already set up the first admin
    error = None
    if not secrets.compare_digest(str(form.get("code", "")).strip().lower(), code):
        error = "That isn't the setup code. It's in the web container's log."
    elif not str(form.get("name", "")).strip() or "@" not in str(form.get("email", "")):
        error = "Enter your name and email."
    else:
        error = security.password_problem(str(form.get("password", "")))
    if error:
        return render(request, "setup.html", form=form, error=error, http_status=400)
    uid = await _create_first_admin(
        str(form["name"]).strip(), str(form["email"]).strip(), security.hash_password(str(form["password"])))
    if uid is None:
        return redirect("/login")        # another process created the first admin first
    await db.audit(str(form["name"]).strip(), "Created the first admin account")
    await db.execute("DELETE FROM settings WHERE key = %s", SETUP_CODE_KEY)
    _sign_in(request, uid)
    flash(request, "Your admin account is ready. Next: add an SSH key or an enrolment token, then hosts.")
    return redirect("/settings/keys")


@app.get("/welcome/{token}", response_class=HTMLResponse)
async def welcome_page(request: Request, token: str):
    person = await db.fetchone("SELECT id, name, email FROM users WHERE setup_token = %s AND setup_expires > NOW()",
                               security.token_hash(token))
    return render(request, "welcome.html", person=person, error=None, http_status=200 if person else 404)


@app.post("/welcome/{token}")
async def welcome(request: Request, token: str):
    form = await form_data(request)
    person = await db.fetchone("SELECT id, name, email FROM users WHERE setup_token = %s AND setup_expires > NOW()",
                               security.token_hash(token))
    if not person:
        return render(request, "welcome.html", person=None, error=None, http_status=404)
    error = security.password_problem(str(form.get("password", "")), str(form.get("confirm", "")))
    if error:
        return render(request, "welcome.html", person=person, error=error, http_status=400)
    # A new password ends every session from before it (a reset locks an intruder out).
    version = await db.fetchval(
        """UPDATE users SET password_hash = %s, setup_token = NULL, setup_expires = NULL, last_login = NOW(),
                            session_version = session_version + 1
            WHERE id = %s RETURNING session_version""",
        security.hash_password(str(form["password"])), person["id"])
    await db.audit(person["name"], "Set a password from a setup link")
    _sign_in(request, person["id"], version)
    return redirect("/")


# ─── Overview ───────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def overview(request: Request):
    o = await admin_actions.overview(who(request))
    days, oses = o["days"], o["oses"]
    peak = max([d["hosts"] for d in days] + [1])
    top_os = max([o["n"] for o in oses] + [1])
    return render(request, "overview.html", t=o["totals"], pkgs=o["packages"], runs24=o["runs_24h"],
                  groups=o["groups"], runs=o["recent_runs"], days=days, peak=peak, oses=oses, top_os=top_os,
                  attention=o["attention"])
