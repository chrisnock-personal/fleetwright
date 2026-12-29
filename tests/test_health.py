"""The health check after patching (#92): a real local web server, no database."""

import asyncio
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fleetwright import fleet, gateway, health


class Handler(BaseHTTPRequestHandler):
    answers: dict = {}
    seen: list = []

    def do_GET(self):
        self.seen.append(self.path)
        queue = self.answers.get(self.path, [200])
        status = queue.pop(0) if len(queue) > 1 else queue[0]
        if status == "slow":
            time.sleep(2)
            status = 200
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/ok")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    Handler.answers, Handler.seen = {}, []
    monkeypatch.setattr(health, "RETRY_DELAY", 0)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def check(url, **over):
    return {"name": "web-01", "address": "127.0.0.1", "group_id": 4, "health_url": url,
            "health_timeout": 1, "health_retries": 2, "health_stop": True, **over}


def run(c):
    lines = []

    async def line(text):
        lines.append(text)

    return asyncio.run(health.run(c, line)), lines


def test_pass(server):
    outcome, lines = run(check(server + "/ok"))
    assert outcome == {"ok": True, "detail": "HTTP 200", "stop": True, "group_id": 4}
    assert len(lines) == 1


def test_fail_uses_every_retry(server):
    Handler.answers["/down"] = [503]
    outcome, lines = run(check(server + "/down"))
    assert not outcome["ok"] and outcome["detail"] == "HTTP 503"
    assert len(Handler.seen) == 3 and "try 3 of 3" in lines[-1]


def test_slow_start_passes_on_a_later_try(server):
    Handler.answers["/warming"] = [503, 502, 200]
    assert run(check(server + "/warming"))[0]["ok"]


def test_timeout(server):
    Handler.answers["/slow"] = ["slow"]
    outcome, _ = run(check(server + "/slow", health_retries=0))
    assert not outcome["ok"] and "no answer within 1 s" in outcome["detail"]


def test_redirect_is_not_healthy(server):
    Handler.answers["/login"] = [302]
    outcome, _ = run(check(server + "/login", health_retries=0))
    assert not outcome["ok"] and Handler.seen == ["/login"]


def test_host_placeholder_only_takes_an_address_or_name():
    url = "http://{host}:8080/health"
    assert health.target(url, "10.0.0.5") == "http://10.0.0.5:8080/health"
    assert health.target(url, "web-01.example.net") == "http://web-01.example.net:8080/health"
    assert health.target(url, "fd00::5") == "http://[fd00::5]:8080/health"
    for bad in ("", None, "evil.example/path?x=", "a@b", "a b", "a:22", "a#"):
        with pytest.raises(ValueError):
            health.target(url, bad)


def test_link_local_is_refused():
    ok, why = asyncio.run(health.probe("http://169.254.169.254/latest/", 1))
    assert not ok and "link-local" in why


@pytest.mark.parametrize("url", ["ftp://x/y", "file:///etc/passwd", "https://u:p@example.net/", "http://",
                                 "http://example.net/a b", "http://example.net:99999/"])
def test_bad_addresses(url):
    assert health.url_problem(url)


def test_good_addresses():
    assert not health.url_problem("https://app.example.net/health")
    assert not health.url_problem("http://{host}:8080/ready?full=1")


def test_failed_check_stops_the_run(monkeypatch):
    """The next batch must not open, whatever the failure limit says."""
    done = []

    async def fetch(sql, *args):
        if "FROM runs WHERE status" in sql:
            return [{"id": 9, "status": "running", "max_failures": 0, "booking_id": None,
                     "window_end": None, "on_window_close": "finish_started"}]
        return [{"status": "failed", "n": 1}, {"status": "waiting", "n": 2}]

    async def fetchval(sql, *args):
        return "web-01"

    async def skip(run_id, why):
        done.append(("skip", why))

    async def finish(run, status, note):
        done.append((status, note))

    monkeypatch.setattr(fleet.db, "fetch", fetch)
    monkeypatch.setattr(fleet.db, "fetchval", fetchval)
    monkeypatch.setattr(fleet, "_skip_rest", skip)
    monkeypatch.setattr(fleet, "_finish", finish)
    asyncio.run(fleet.advance_runs())
    assert done == [("skip", "health check failed on web-01"),
                    ("failed", "Stopped: health check failed on web-01")]


@pytest.mark.parametrize("passes", [True, False])
def test_agent_apply_waits_for_the_check(monkeypatch, passes):
    calls = {"execute": [], "finish": []}

    async def for_host(host_id):
        return check("http://unused.invalid/")

    async def run_check(c, line, service_probe=None):
        return {"ok": passes, "detail": "HTTP 200" if passes else "HTTP 503", "stop": True, "group_id": 4}

    async def execute(sql, *args):
        calls["execute"].append((sql, args))
        return 1

    async def fetchval(sql, *args):
        return 1

    async def append_log(task_id, text):
        pass

    async def finish_task(task_id, ok, detail, result=None):
        calls["finish"].append((task_id, ok, detail, result))

    monkeypatch.setattr(health, "for_host", for_host)
    monkeypatch.setattr(health, "run", run_check)
    monkeypatch.setattr(gateway.db, "execute", execute)
    monkeypatch.setattr(gateway.db, "fetchval", fetchval)
    monkeypatch.setattr(fleet, "append_log", append_log)
    monkeypatch.setattr(fleet, "finish_task", finish_task)

    async def go():
        await gateway.finish_apply({"id": 5, "host_id": 1}, "2 updates changed", {"ok": True})
        assert not calls["finish"]                  # still running: the next batch is held
        await asyncio.gather(*gateway.checks)

    asyncio.run(go())
    assert calls["execute"][0][1][0] == health.CHECKING
    (task_id, ok, detail, result), = calls["finish"]
    assert (task_id, ok) == (5, passes) and result["health"]["ok"] is passes
    assert detail == ("2 updates changed" if passes else "Health check failed: HTTP 503 (2 updates changed)")
