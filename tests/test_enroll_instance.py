"""Enrolment end to end: an agent's own instance id decides which host it is,
even when several containers report the same machine id, hostname and boot id.
An agent that doesn't send one still uses the old machine/hostname/boot checks."""

import asyncio
from types import SimpleNamespace

import pytest

from fleetwright import fleet, gateway, security

TOKEN = "an-enrolment-token-for-these-tests"   # only its hash is ever kept
ID_A = "11111111-1111-4111-8111-111111111111"
ID_B = "22222222-2222-4222-8222-222222222222"
SHARED = {"hostname": "web", "machine_id": "machine-a", "boot_id": "kernel-boot",
          "address": "10.9.0.1", "os_id": "ubuntu", "os_version": "24.04", "family": "apt"}


class FakeDB:
    """Just the queries enroll() and record_facts() make, against in-memory hosts."""

    def __init__(self):
        self.hosts = []
        self.audit_log = []
        self.next_id = 1

    async def fetchone(self, sql, *args):
        if "UPDATE enroll_tokens" in sql:
            return {"id": 7, "group_id": None, "tags": [], "label": "test token"} \
                if args[0] == security.token_hash(TOKEN) else None
        if "WHERE name = %s" in sql:
            return next((h for h in self.hosts if h["name"] == args[0]), None)
        raise AssertionError(f"unexpected fetchone: {sql}")

    async def fetch(self, sql, *args):
        assert "SELECT id, name, hostname" in sql
        machine, _, instance, _ = args
        return [dict(h) for h in sorted(self.hosts, key=lambda h: h["id"])
                if h["mode"] == "agent"
                and ((machine and h["machine_id"] == machine)
                     or (instance and h["instance_id"] == instance))]

    async def fetchval(self, sql, *args):
        assert "INSERT INTO hosts" in sql
        name, address, group, tags, token_hash, _pin, instance = args
        host = {"id": self.next_id, "name": name, "address": address, "mode": "agent",
                "group_id": group, "tags": tags, "agent_token_hash": token_hash,
                "instance_id": instance, "machine_id": None, "hostname": None,
                "boot_id": None, "agent_connected": False}
        self.next_id += 1
        self.hosts.append(host)
        return host["id"]

    async def execute(self, sql, *args):
        if "UPDATE enroll_tokens" in sql:
            return 1
        if "UPDATE hosts SET agent_token_hash" in sql:
            token_hash, _pin, instance, host_id = args
            h = self._host(host_id)
            h["agent_token_hash"] = token_hash
            h["instance_id"] = instance or h["instance_id"]
            return 1
        if "UPDATE hosts SET os_id" in sql:
            h = self._host(args[-1])
            keys = ("os_id", "os_version", "os_codename", "os_pretty", "family", "kernel",
                    "boot_id", "booted_at", "machine_id", "instance_id", "hostname")
            for key, value in zip(keys, args):
                if value is not None:
                    h[key] = value
            return 1
        raise AssertionError(f"unexpected execute: {sql}")

    async def audit(self, actor, what):
        self.audit_log.append((actor, what))

    def _host(self, host_id):
        return next(h for h in self.hosts if h["id"] == host_id)


@pytest.fixture
def db(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(gateway, "db", fake)
    monkeypatch.setattr(fleet, "db", fake)
    return fake


def enroll(facts, proof=None):
    """Enrol with the shared enrolment token; proof is the agent token a reinstall
    sends (what the host already holds in /etc/fleetwright-agent)."""
    class Request:
        client = SimpleNamespace(host="192.0.2.10")

        async def json(self):
            body = {"token": TOKEN, "facts": facts}
            if proof is not None:
                body["agent_token"] = proof
            return body

    return asyncio.run(gateway.enroll(Request()))


def facts(instance=None, **changes):
    return dict(SHARED, instance_id=instance, **changes)


def test_two_containers_with_identical_legacy_facts_get_two_hosts(db):
    # Same image: same machine id, hostname and kernel boot id. Only the agents'
    # own instance ids differ, and neither enrolment may take over the other host.
    a = enroll(facts(ID_A))
    token_a = db.hosts[0]["agent_token_hash"]
    b = enroll(facts(ID_B))
    assert b["host_id"] != a["host_id"]
    assert b["name"] != a["name"]
    assert [h["instance_id"] for h in db.hosts] == [ID_A, ID_B]
    assert db.hosts[0]["agent_token_hash"] == token_a
    assert db.hosts[0]["agent_token_hash"] != db.hosts[1]["agent_token_hash"]
    assert "same /etc/machine-id" in db.audit_log[-1][1]


def test_a_reinstall_with_the_same_instance_id_keeps_its_host(db):
    first = enroll(facts(ID_A))
    again = enroll(facts(ID_A, machine_id="machine-b", boot_id="boot-b"), proof=first["agent_token"])
    assert again["host_id"] == first["host_id"]
    assert again["name"] == first["name"]
    assert "Re-enrolled" in db.audit_log[-1][1]


def test_an_agent_without_an_instance_id_uses_the_old_checks(db):
    first = enroll(facts())
    db.hosts[0]["agent_connected"] = True   # install.sh enrols before restarting the old agent
    again = enroll(facts(), proof=first["agent_token"])
    assert again["host_id"] == first["host_id"]
    assert db.audit_log[-1][1].startswith("Re-enrolled")

    # A clone with a different boot id while the original is connected still gets
    # a host of its own: the legacy fallback hasn't gone away.
    clone = enroll(facts(boot_id="boot-b"))
    assert clone["host_id"] != first["host_id"]


def test_an_upgraded_legacy_host_records_its_instance_id(db):
    first = enroll(facts())
    asyncio.run(fleet.record_facts(first["host_id"], facts(ID_A)))
    assert db.hosts[0]["instance_id"] == ID_A
    assert enroll(facts(ID_A), proof=first["agent_token"])["host_id"] == first["host_id"]
    assert enroll(facts(ID_B))["host_id"] != first["host_id"]


# ─── #79: an enrolment token alone must not take over an existing host ───────

def victim(db, instance=ID_A, **changes):
    """An enrolled host whose agent holds its own token; returns (host, agent token)."""
    first = enroll(facts(instance, **changes))
    return db.hosts[0], first["agent_token"]


def assert_not_taken_over(db, host, token_hash, result):
    assert result["host_id"] != host["id"]
    assert result["name"] != host["name"]
    assert host["agent_token_hash"] == token_hash     # the real agent still connects
    assert "didn't present that host's agent token" in db.audit_log[-1][1]


def test_a_copied_instance_id_does_not_take_over_the_host(db):
    host, _ = victim(db)
    before = host["agent_token_hash"]
    # Path A: the attacker copies the instance id (shown to viewers) from another machine.
    attack = enroll(facts(ID_A, machine_id="attacker", boot_id="attacker-boot", hostname="evil"))
    assert_not_taken_over(db, host, before, attack)


def test_a_copied_machine_id_and_hostname_do_not_take_over_an_offline_host(db):
    host, _ = victim(db, instance=None)
    host["agent_connected"] = False                   # e.g. rebooting
    before = host["agent_token_hash"]
    # Path B: no instance id; the machine id and hostname match, so the old checks
    # would treat it as a reinstall.
    attack = enroll(facts(None, boot_id="attacker-boot"))
    assert_not_taken_over(db, host, before, attack)


def test_a_wrong_agent_token_is_no_proof(db):
    host, _ = victim(db)
    before = host["agent_token_hash"]
    attack = enroll(facts(ID_A), proof="not-the-hosts-token")
    assert_not_taken_over(db, host, before, attack)


def test_a_name_match_does_not_take_over_an_older_host(db):
    # An agent host from before machine ids were recorded is matched by name alone.
    host, _ = victim(db, instance=None)
    host["machine_id"] = None
    before = host["agent_token_hash"]
    attack = enroll({"hostname": "web", "address": "10.9.0.66"})
    assert_not_taken_over(db, host, before, attack)


def test_a_name_match_with_the_hosts_token_keeps_an_older_host(db):
    host, token = victim(db, instance=None)
    host["machine_id"] = None
    again = enroll({"hostname": "web", "address": "10.9.0.1"}, proof=token)
    assert again["host_id"] == host["id"]
    assert db.audit_log[-1][1].startswith("Re-enrolled")


def test_an_admin_allowing_re_enrolment_lets_a_reinstall_without_its_token_keep_the_host(db):
    host, _ = victim(db)
    host["agent_token_hash"] = None                   # what hosts.allow_reenrol does
    host["reenrol_open"] = True                       # ...and its window is still open
    again = enroll(facts(ID_A, boot_id="boot-b"))
    assert again["host_id"] == host["id"]
    assert host["agent_token_hash"] == gateway.security.token_hash(again["agent_token"])
    assert db.audit_log[-1][1].startswith("Re-enrolled")


def test_an_expired_re_enrolment_window_is_no_window(db):
    host, _ = victim(db)
    host["agent_token_hash"] = None                   # cleared by an admin, but the window has closed
    host["reenrol_open"] = False
    again = enroll(facts(ID_A, boot_id="boot-b"))
    assert_not_taken_over(db, host, None, again)


def _agent_module():
    import importlib.util
    import sys
    from fleetwright import pkgops
    sys.modules.setdefault("pkgops", pkgops)
    spec = importlib.util.spec_from_file_location("fleetwright_agent_79", gateway.AGENT_FILES["fleetwright_agent.py"])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_reinstalling_agent_sends_its_token_only_to_its_own_server(tmp_path, monkeypatch):
    import json
    agent = _agent_module()
    conf = tmp_path / "agent.json"
    monkeypatch.setattr(agent, "CONFIG_PATH", str(conf))
    assert agent.existing_agent_token("https://fw:8443") == ""            # first install
    conf.write_text(json.dumps({"server": "https://fw:8443", "token": "held-token"}))
    assert agent.existing_agent_token("https://fw:8443") == "held-token"  # reinstall
    assert agent.existing_agent_token("https://other:8443") == ""         # never to another server
    conf.write_text("not json")
    assert agent.existing_agent_token("https://fw:8443") == ""

    sent = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"agent_token": "new", "host_id": 1, "name": "web"}).encode()

    def urlopen(req, timeout, context):
        sent.update(json.loads(req.data))
        return Response()

    conf.write_text(json.dumps({"server": "https://fw:8443", "token": "held-token"}))
    monkeypatch.setattr(agent.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(agent, "host_facts", lambda server: {"hostname": "web"})
    assert agent.enroll("https://fw:8443/", "enrol-token") == 0
    assert sent["agent_token"] == "held-token" and sent["token"] == "enrol-token"
    assert json.loads(conf.read_text())["token"] == "new"
