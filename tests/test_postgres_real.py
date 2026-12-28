"""Regressions that a mocked connection cannot catch (#74, #76).

Set TEST_DATABASE_URL to a throwaway Postgres database to run these. CI provides
one; locally: podman run --rm -d -p 55432:5432 -e POSTGRES_PASSWORD=fwtest
postgres:16 and TEST_DATABASE_URL=postgresql://postgres:fwtest@localhost:55432/postgres.
"""

import asyncio
import json
import os

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import dict_row

from fleetwright import config, db, fleet, web


@pytest.fixture
def pg(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL is not set; no real Postgres to test against")

    monkeypatch.setattr(config, "DATABASE_URL", url)
    # psycopg_pool binds workers to the loop that opened it: keep setup, test and
    # teardown on one loop rather than a separate asyncio.run() for each.
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(asyncio.to_thread(db._apply_migrations, url))
        with psycopg.connect(url, autocommit=True, row_factory=dict_row) as raw:
            names = [r["tablename"] for r in raw.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename NOT LIKE '\\_yoyo%' ORDER BY tablename").fetchall()]
            if names:
                raw.execute(sql.SQL("TRUNCATE TABLE {} RESTART IDENTITY CASCADE").format(
                    sql.SQL(", ").join(sql.Identifier(n) for n in names)))
        loop.run_until_complete(db.open_pool())
        yield loop
    finally:
        loop.run_until_complete(db.close_pool())
        loop.close()


def test_first_admin_is_created_against_real_postgres(pg):
    async def check():
        uid = await web._create_first_admin("Vic", "Vic@Example.com", "hash")
        assert uid == 1
        assert await db.fetch("SELECT email, name, role FROM users") == [
            {"email": "vic@example.com", "name": "Vic", "role": "admin"}]
        # The advisory lock still lets only one process create the first admin.
        assert await web._create_first_admin("Other", "other@example.com", "hash") is None
        assert await db.fetchval("SELECT COUNT(*) FROM users") == 1

    pg.run_until_complete(check())


def test_clearing_a_lockout_frees_only_that_account_against_real_postgres(pg):
    from fleetwright import unlock

    async def check():
        for email in ("vic@example.com", "other@example.com"):
            await db.execute(
                "INSERT INTO users (email, name, role, password_hash) VALUES (%s, %s, 'admin', 'hash')",
                email, email.split("@")[0])
        for _ in range(web.FAILURE_LIMIT):
            await web._record_failure("10.0.0.1|vic@example.com")
        for _ in range(web.ACCOUNT_FAILURE_LIMIT):
            await web._record_failure("*|vic@example.com")
        await web._record_failure("10.0.0.2|other@example.com")
        assert await web._throttled("10.0.0.1|vic@example.com")
        assert await web._throttled("*|vic@example.com", web.ACCOUNT_FAILURE_LIMIT)

        assert await unlock.clear_lockout("  Vic@Example.com ")
        assert not await web._throttled("10.0.0.1|vic@example.com")
        assert not await web._throttled("*|vic@example.com", web.ACCOUNT_FAILURE_LIMIT)
        # Another account's failures are left alone, and an unknown email changes nothing.
        assert await db.fetchval(
            "SELECT COUNT(*) FROM sign_in_failures WHERE key = '10.0.0.2|other@example.com'") == 1
        assert not await unlock.clear_lockout("nobody@example.com")
        assert await db.fetchval(
            "SELECT COUNT(*) FROM audit_log WHERE what = 'Cleared the sign-in lockout for vic@example.com'") == 1

    pg.run_until_complete(check())


def test_allow_re_enrolment_window_closes_after_24_hours_against_real_postgres(pg):
    from fleetwright import gateway
    from fleetwright.actions import hosts as host_actions
    from fleetwright.actions.core import Principal

    async def check():
        host_id = await db.fetchval(
            "INSERT INTO hosts (name, mode, agent_token_hash) VALUES ('win-host', 'agent', 'old') RETURNING id")
        admin = Principal(user_id=1, name="Ada", role="admin")
        await host_actions.allow_reenrol(admin, host_id)
        hours = await db.fetchval(
            "SELECT EXTRACT(EPOCH FROM (reenrol_until - NOW())) / 3600 FROM hosts WHERE id = %s", host_id)
        assert 23.9 < float(hours) <= 24.0
        assert (await host_actions.get_host(admin, host_id))["reenrol_open"] is True

        await db.execute("UPDATE hosts SET reenrol_until = NOW() - INTERVAL '1 second' WHERE id = %s", host_id)
        assert (await host_actions.get_host(admin, host_id))["reenrol_open"] is False
        row = await db.fetchone(
            """SELECT *, (reenrol_until IS NOT NULL AND reenrol_until > NOW()) AS reenrol_open
                 FROM hosts WHERE id = %s""", host_id)
        assert gateway.proves_host(row, "") is False

    pg.run_until_complete(check())


def test_unowned_hold_is_persisted_and_notified_once_against_real_postgres(pg):
    async def check():
        host_id = await db.fetchval("INSERT INTO hosts (name, mode) VALUES ('hold-host', 'ssh') RETURNING id")
        await db.execute("INSERT INTO notify_channels (name, kind, events) VALUES ('qa', 'webhook', %s)",
                         ["snapd.unowned_hold"])
        result = {"snapd": {"present": True, "unowned_hold": True,
                            "release": {"requested": False, "released": True}}}

        await fleet.record_scan(host_id, result)
        host = await db.fetchone("SELECT snapd, unowned_hold_notified FROM hosts WHERE id = %s", host_id)
        assert host["snapd"]["unowned_hold"] is True
        assert host["unowned_hold_notified"] is True
        outbox = await db.fetch("SELECT event, subject, link FROM notify_outbox")
        assert len(outbox) == 1
        assert outbox[0]["event"] == "snapd.unowned_hold"
        assert "hold-host" in outbox[0]["subject"] and f"/hosts/{host_id}" in outbox[0]["link"]

        # The UPDATE's RETURNING set is empty the second time: no repeat notice.
        await fleet.record_scan(host_id, result)
        assert await db.fetchval("SELECT COUNT(*) FROM notify_outbox") == 1

    pg.run_until_complete(check())


def test_an_enrolment_token_cannot_take_over_a_host_against_real_postgres(pg, monkeypatch):
    """#79: re-keying an existing agent host needs its own agent token or an admin."""
    from types import SimpleNamespace

    from fleetwright import gateway, security
    from fleetwright.actions import hosts
    from fleetwright.actions.core import Principal

    monkeypatch.setattr(gateway, "server_pin", lambda: "")
    enrol_token = "a-shared-enrolment-token"
    facts = {"hostname": "web", "machine_id": "m-1", "boot_id": "b-1", "instance_id": "i-1"}

    async def enroll(body):
        class Request:
            client = SimpleNamespace(host="192.0.2.10")

            async def json(self):
                return dict(body, token=enrol_token)

        return await gateway.enroll(Request())

    async def check():
        await db.execute("""INSERT INTO enroll_tokens (token_hash, label, expires_at, created_by)
                            VALUES (%s, 'shared', NOW() + INTERVAL '1 day', 'test')""", security.token_hash(enrol_token))
        first = await enroll({"facts": facts})
        stored = await db.fetchval("SELECT agent_token_hash FROM hosts WHERE id = %s", first["host_id"])

        attack = await enroll({"facts": dict(facts, machine_id="m-evil", hostname="evil")})
        assert attack["host_id"] != first["host_id"]
        assert await db.fetchval("SELECT agent_token_hash FROM hosts WHERE id = %s", first["host_id"]) == stored

        again = await enroll({"facts": facts, "agent_token": first["agent_token"]})
        assert again["host_id"] == first["host_id"]

        admin = Principal(user_id=1, name="Ada", role="admin")
        await hosts.allow_reenrol(admin, first["host_id"])
        assert await db.fetchval("SELECT agent_token_hash FROM hosts WHERE id = %s", first["host_id"]) is None
        fresh = await enroll({"facts": facts})
        assert fresh["host_id"] == first["host_id"]
        assert await db.fetchval("SELECT agent_token_hash FROM hosts WHERE id = %s",
                                 first["host_id"]) == security.token_hash(fresh["agent_token"])

    pg.run_until_complete(check())


def test_compliance_report_and_the_security_clock_against_real_postgres(pg):
    from fleetwright.actions import compliance
    from fleetwright.actions.core import Principal

    def scan(version):
        return {"pending": [{"name": "openssl", "current": "1", "available": version, "is_security": True,
                             "kind": "security"}], "pending_count": 1, "security_count": 1}

    async def check():
        gid = await db.fetchval("INSERT INTO groups (name) VALUES ('web') RETURNING id")
        hid = await db.fetchval("INSERT INTO hosts (name, mode, group_id) VALUES ('web-07','ssh',%s) RETURNING id",
                                gid)
        await db.execute("INSERT INTO hosts (name, mode) VALUES ('new-01','agent')")
        await fleet.record_scan(hid, scan("2"))
        await db.execute("UPDATE pending_updates SET security_since = NOW() - INTERVAL '40 days', "
                         "first_seen_at = NOW() - INTERVAL '40 days'")
        await fleet.record_scan(hid, scan("3"))      # a newer version doesn't restart the clock
        viewer = Principal(1, "Vic", "viewer")
        r = await compliance.report(viewer)
        assert [(h["host"], h["status"], h["days_overdue"]) for h in r["hosts"]] == [
            ("web-07", "overdue", 11), ("new-01", "unknown", 0)]
        await db.execute("UPDATE hosts SET os_holds = '{openssl}' WHERE id = %s", hid)
        r = await compliance.report(viewer, group=str(gid))
        assert [(h["status"], h["held_packages"]) for h in r["hosts"]] == [("held", ["openssl"])]
        assert [h["host"] for h in (await compliance.report(viewer, group="none"))["hosts"]] == ["new-01"]

        # The same report through the API route, as JSON and CSV.
        from fleetwright.api import compliance_report
        as_json = await compliance_report(group="", days=7, format="json", who=viewer)
        assert json.loads(as_json.body)["counts"]["held"] == 1
        as_csv = await compliance_report(group="", days=30, format="csv", who=viewer)
        assert as_csv.media_type.startswith("text/csv")
        assert as_csv.body.decode().splitlines()[0].startswith("Host,Group,Status")

    pg.run_until_complete(check())


def test_reboot_overdue_is_reported_once_per_spell(pg):
    """#96: the clock survives scans, resets when the flag clears, and each spell is one notice."""
    from fleetwright import notify

    async def go():
        hid = await db.fetchval("INSERT INTO hosts (name, mode) VALUES ('web-02', 'ssh') RETURNING id")
        need = {"pending": [], "reboot_required": True}
        await fleet.record_scan(hid, need)
        since = await db.fetchval("SELECT reboot_required_since FROM hosts WHERE id = %s", hid)
        await fleet.record_scan(hid, need)
        assert await db.fetchval("SELECT reboot_required_since FROM hosts WHERE id = %s", hid) == since

        async def age():
            await db.execute("UPDATE hosts SET reboot_required_since = NOW() - INTERVAL '8 days'")

        async def sent():
            return await db.fetch("SELECT subject, body FROM notify_outbox ORDER BY id")

        await age()
        await db.execute("""INSERT INTO notify_channels (name, kind, config, events, created_by)
                            VALUES ('other', 'webhook', '{}', '{run_failed}', 't')""")
        await notify.check_reboot_overdue()
        assert await sent() == []
        assert not await db.fetchval("SELECT reboot_notified FROM hosts WHERE id = %s", hid)

        await db.execute("UPDATE notify_channels SET events = '{reboot_overdue}'")
        await notify.check_reboot_overdue()
        await notify.check_reboot_overdue()
        first, = await sent()
        assert first["subject"] == "web-02 still needs a reboot"
        assert "needed a reboot for 8 days" in first["body"]

        await fleet.record_scan(hid, {"pending": [], "reboot_required": False})
        row = await db.fetchone("SELECT reboot_required_since, reboot_notified FROM hosts WHERE id = %s", hid)
        assert row == {"reboot_required_since": None, "reboot_notified": False}
        await fleet.record_scan(hid, need)
        await notify.check_reboot_overdue()
        assert len(await sent()) == 1           # a new spell starts from zero
        await age()
        await notify.check_reboot_overdue()
        assert len(await sent()) == 2

    pg.run_until_complete(go())


def test_group_health_check_is_saved_and_its_last_run_counted(pg):
    """#92: the settings, the jsonb counting of the last run, and no address for viewers."""
    from fleetwright.actions import admin
    from fleetwright.actions.core import Principal

    boss = Principal(1, "Ada", "admin")

    async def go():
        gid = (await admin.save_group(boss, "web"))["group_id"]
        await admin.save_group_health(boss, gid, "http://{host}/health", "5", "1", True)
        assert "health_url" not in (await admin.list_groups(boss))["groups"][0]
        assert (await admin.group_health(boss, gid))["last_run"] is None
        hosts = [await db.fetchval("INSERT INTO hosts (name, mode, group_id) VALUES (%s, 'ssh', %s) RETURNING id",
                                   f"web-{i}", gid) for i in range(3)]
        run_id = await fleet.create_run(kind="apply", title="Patch web", actor="Ada", host_ids=hosts,
                                        batch_size=1)
        first = await db.fetchval("SELECT id FROM tasks WHERE run_id = %s AND batch = 0", run_id)
        await fleet.finish_task(first, False, "Health check failed",
                                {"health": {"ok": False, "stop": True, "group_id": gid, "detail": "HTTP 503"}})
        await fleet.advance_runs()
        run = await db.fetchone("SELECT status, note FROM runs WHERE id = %s", run_id)
        assert run == {"status": "failed", "note": "Stopped: health check failed on web-0"}
        last = (await admin.group_health(boss, gid))["last_run"]
        assert (last["passed"], last["checked"], last["batches_held"]) == (0, 1, 2)

    pg.run_until_complete(go())


def test_preflight_from_the_apply_button_to_the_run_against_real_postgres(pg, monkeypatch):
    """#93: the SQL behind the check, the answers coming back, and Start."""
    from fleetwright import gateway, preflight, sshrun, worker
    from fleetwright.actions import hosts as host_actions
    from fleetwright.actions import runs as run_actions
    from fleetwright.actions.core import Principal

    async def check():
        async def host(name, mode="agent", version="0.4.5", connected=True):
            return await db.fetchval(
                """INSERT INTO hosts (name, mode, agent_version, agent_bundle, agent_connected)
                   VALUES (%s, %s, %s, 'x', %s) RETURNING id""", name, mode, version, connected)

        good, full = await host("good"), await host("full")
        away = await host("away", connected=False)
        slow = await host("slow")
        ssh = await host("old-ssh", "ssh", None)
        await db.execute("""INSERT INTO ssh_credentials (id, name, username, private_key_enc, public_key)
                            VALUES (1, 'k', 'root', 'x', 'x')""")
        await db.execute("UPDATE hosts SET credential_id = 1 WHERE id = %s", ssh)
        who = Principal(user_id=1, name="Ada", role="admin")

        token = await preflight.create("security", [good, full, away, slow, ssh], back="/hosts")
        first = await preflight.load(token)
        assert {h["name"]: h["state"] for h in first["hosts"]} == {
            "good": "checking", "full": "checking", "away": "not_checked", "slow": "checking",
            "old-ssh": "checking"}
        # The check isn't shown as the host's work or history.
        assert (await host_actions.get_host(who, good))["active_task"] is None
        assert (await host_actions.history(who, good))["tasks"] == []

        async def answer(host_id, result):
            task = await db.fetchone("UPDATE tasks SET status = 'running' WHERE host_id = %s AND op = 'preflight' "
                                     "RETURNING *", host_id)
            await gateway.task_result(None, task, result)

        await answer(good, {"ok": True, "low": [], "lock": {"by": "apt", "pid": 7}})
        await answer(full, {"ok": True, "low": ["/ has 800 MB free, needs 2048 MB"], "lock": None})

        async def old_script(host_row, op, arg, on_line, conn=None):
            assert op == "preflight" and arg["min_free_mb"]["/"] == 2048
            return {"ok": False, "error": "unknown operation preflight"}

        monkeypatch.setattr(sshrun, "run_pkgops", old_script)
        await worker.run_ssh_task(await db.fetchone(
            "UPDATE tasks SET status = 'running' WHERE host_id = %s RETURNING *", ssh))
        assert await db.fetchval("SELECT COUNT(*) FROM hosts WHERE last_error IS NOT NULL") == 0

        # A host that doesn't answer in time is given up on.
        await db.execute("UPDATE tasks SET created_at = NOW() - INTERVAL '2 minutes' WHERE op = 'preflight'")
        done = await preflight.load(token)
        assert {h["name"]: h["state"] for h in done["hosts"]} == {
            "good": "ready", "full": "skipped", "away": "not_checked", "slow": "not_checked",
            "old-ssh": "not_checked"}

        ids = preflight.to_start(done, [str(good), str(full), str(slow)], [])
        assert ids == [good]
        assert await preflight.discard(token) == 5
        assert await preflight.load(token) is None
        run = await run_actions.start(who, kind="apply", target={"hosts": ids}, selection=done["selection"],
                                      title=done["title"])
        row = await db.fetchone("SELECT title, reboot FROM runs WHERE id = %s", run["run_id"])
        assert row == {"title": "Security updates", "reboot": "never"}
        assert [t["host_id"] for t in await db.fetch("SELECT host_id FROM tasks WHERE run_id = %s",
                                                     run["run_id"])] == [good]

    pg.run_until_complete(check())
