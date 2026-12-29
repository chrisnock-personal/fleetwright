"""The service-name part of the check after patching (#92): the name rules, the answer
each kind of host gives, and the operation that runs on the host. No database, no network."""

import asyncio
import subprocess

import pytest

from fleetwright import gateway, health, pkgops, worker


def check(**over):
    base = {"health_url": "", "address": "10.0.0.5", "health_service": "nginx", "health_timeout": 5,
            "health_retries": 0, "health_stop": True, "group_id": 3}
    base.update(over)
    return base


async def quiet(text):
    pass


@pytest.mark.parametrize("name", ["", "nginx", "ssh.service", "my_app-2"])
def test_good_service_names(name):
    assert health.service_problem(name) is None


@pytest.mark.parametrize("name", ["-x", ".x", "a b", "x;reboot", "a/b", "a" * 101, "x\n"])
def test_bad_service_names(name):
    assert health.service_problem(name)


def test_service_up_passes():
    async def up(name, timeout):
        return True, "active"

    result = asyncio.run(health.run(check(), quiet, service_probe=up))
    assert result == {"ok": True, "detail": "service nginx: active", "stop": True, "group_id": 3}


def test_service_down_fails():
    async def down(name, timeout):
        return False, "inactive"

    result = asyncio.run(health.run(check(), quiet, service_probe=down))
    assert result == {"ok": False, "detail": "service nginx: inactive", "stop": True, "group_id": 3}


def test_no_way_to_ask_is_not_a_pass():
    result = asyncio.run(health.run(check(), quiet))
    assert result["ok"] is False and result["detail"] == "service nginx: not checked"


def test_url_and_service_must_both_pass(monkeypatch):
    async def fake_probe(url, timeout):
        return True, "HTTP 200"

    async def down(name, timeout):
        return False, "inactive"

    monkeypatch.setattr(health, "probe", fake_probe)
    result = asyncio.run(health.run(check(health_url="http://app.example.net/health"), quiet, service_probe=down))
    assert result["ok"] is False
    assert result["detail"] == "http://app.example.net/health: HTTP 200; service nginx: inactive"


def test_service_is_retried_like_the_url(monkeypatch):
    monkeypatch.setattr(health, "RETRY_DELAY", 0)
    calls = []

    async def slow_start(name, timeout):
        calls.append(name)
        return (len(calls) == 3), ("active" if len(calls) == 3 else "activating")

    result = asyncio.run(health.run(check(health_retries=2), quiet, service_probe=slow_start))
    assert result["ok"] is True and len(calls) == 3


class FakeAgent:
    host_id = 7

    def __init__(self, answer):
        self.answer = answer
        self.sent = []

    async def send(self, msg):
        self.sent.append(msg)
        if self.answer is not None:
            # The agent's answer arrives through the same handler the gateway uses for results.
            await gateway.handle(self, {"type": "result", "task_id": msg["task_id"], "result": self.answer})


def test_agent_answers_the_query(monkeypatch):
    agent = FakeAgent({"ok": True, "state": "active"})
    monkeypatch.setitem(gateway.connected, 7, agent)
    assert asyncio.run(gateway.agent_service_probe(7)("nginx", 5)) == (True, "active")
    (msg,) = agent.sent
    assert msg["op"] == "service_check" and msg["args"] == {"name": "nginx"}
    assert msg["task_id"].startswith(gateway.SERVICE_PREFIX)
    assert gateway.service_waits == {}


def test_old_agent_is_not_checked(monkeypatch):
    agent = FakeAgent({"ok": False, "error": "operation service_check isn't allowed"})
    monkeypatch.setitem(gateway.connected, 7, agent)
    assert asyncio.run(gateway.agent_service_probe(7)("nginx", 5)) == (
        False, "not checked: this agent needs an update")


def test_disconnected_agent_fails_the_check(monkeypatch):
    monkeypatch.setattr(gateway, "connected", {})
    assert asyncio.run(gateway.agent_service_probe(7)("nginx", 5)) == (False, "the agent isn't connected")


def test_ssh_host_answers(monkeypatch):
    async def run_pkgops(host, op, arg, on_line):
        assert (op, arg) == ("service", {"name": "nginx"})
        return {"ok": True, "state": "active"}

    monkeypatch.setattr(worker.sshrun, "run_pkgops", run_pkgops)
    assert asyncio.run(worker.ssh_service_probe({"id": 1})("nginx", 5)) == (True, "active")


def test_ssh_host_with_old_pkgops_is_not_checked(monkeypatch):
    async def run_pkgops(host, op, arg, on_line):
        return {"ok": False, "error": "unknown operation service"}

    monkeypatch.setattr(worker.sshrun, "run_pkgops", run_pkgops)
    assert asyncio.run(worker.ssh_service_probe({"id": 1})("nginx", 5)) == (
        False, "not checked: this host's pkgops needs an update")


def test_op_service_asks_systemd_with_the_name_as_one_argument(monkeypatch):
    seen = []

    def fake_run(argv, **kwargs):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="active\n", stderr="")

    monkeypatch.setattr(pkgops.subprocess, "run", fake_run)
    assert pkgops.op_service("nginx", lambda text: None) == {"ok": True, "state": "active"}
    assert seen == [["systemctl", "is-active", "--", "nginx"]]


def test_op_service_reports_inactive(monkeypatch):
    monkeypatch.setattr(pkgops.subprocess, "run",
                        lambda argv, **kw: subprocess.CompletedProcess(argv, 3, stdout="inactive\n", stderr=""))
    assert pkgops.op_service("nginx", lambda text: None) == {"ok": False, "state": "inactive"}


@pytest.mark.parametrize("name", ["", None, 5, "-x", "a b", "x;reboot"])
def test_op_service_refuses_other_names(name, monkeypatch):
    monkeypatch.setattr(pkgops.subprocess, "run", lambda *a, **k: pytest.fail("systemctl was run"))
    with pytest.raises(pkgops.OpError):
        pkgops.op_service(name, lambda text: None)
