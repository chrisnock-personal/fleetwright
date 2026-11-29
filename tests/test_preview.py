"""The broad policy preview splits hosts with and without never-install lists (#39):
the many hosts with an empty list must not run a regex for every pending update."""

import asyncio

from fleetwright import fleet, pkgops
from fleetwright.actions import schedules

HOSTS = [
    {"id": 1, "held": []},
    {"id": 2, "held": ["nginx", "openssh-server"]},
    {"id": 3, "held": []},
]
SELECTION = {"mode": "kinds", "kinds": ["bugfix", "enhancement"], "include": ["lib*"], "exclude": ["skip*"]}


def _pend(host_id, name, *, kind="bugfix", kernel=False, current="1"):
    return {"host_id": host_id, "name": name, "arch": "amd64", "current": current, "available": "2",
            "is_security": False, "is_kernel": kernel, "kind": kind, "severity": None}


PENDING = [
    _pend(1, "curl"),
    _pend(1, "libssl", kind="enhancement"),
    _pend(1, "skip-this", current=None),
    _pend(2, "nginx"),
    _pend(2, "openssh-server"),
    _pend(2, "libinput", kernel=True),
    _pend(3, "vim", kind="enhancement"),
    _pend(3, "linux-image", kernel=True, current=None),
]


def _expected():
    updates = affected = kernels = 0
    for host in HOSTS:
        rows = [p for p in PENDING if p["host_id"] == host["id"]]
        chosen, _ = pkgops.select(rows, SELECTION, host["held"])
        if chosen:
            affected += 1
            updates += len(chosen)
            kernels += any(p["is_kernel"] for p in chosen)
    return updates, affected, kernels


def test_selection_sql_has_no_glob_test_for_hosts_without_a_held_list():
    plain, plain_args = schedules.selection_sql(SELECTION, False)
    held, held_args = schedules.selection_sql(SELECTION, True)
    assert "held_re" not in plain
    assert "NOT p.name ~ ANY(h.held_re)" in held
    assert plain_args == held_args == [["skip*"], ["lib*"]]   # values stay parameters in both queries


def test_preview_counts_both_partitions_without_testing_empty_held_lists(monkeypatch):
    queries = []

    async def resolve_target(_target):
        return [h["id"] for h in HOSTS]

    async def fetchone(sql, *args):
        queries.append(sql)
        assert args[0] == [1, 2, 3]
        assert args[1:] == (["skip*"], ["lib*"])
        if "cardinality(held) = 0" in sql:
            assert "held_re" not in sql and "unnest(held)" not in sql
            with_held = False
        elif "cardinality(held) > 0" in sql:
            assert "NOT p.name ~ ANY(h.held_re)" in sql
            assert "unnest(held)" in sql
            with_held = True
        else:
            raise AssertionError(f"preview query doesn't name a held-list partition: {sql}")
        updates = affected = kernels = 0
        for host in HOSTS:
            if bool(host["held"]) != with_held:
                continue
            rows = [p for p in PENDING if p["host_id"] == host["id"]]
            chosen, _ = pkgops.select(rows, SELECTION, host["held"] if with_held else [])
            if chosen:
                affected += 1
                updates += len(chosen)
                kernels += any(p["is_kernel"] for p in chosen)
        return {"updates": updates, "affected": affected, "kernel_hosts": kernels}

    async def fetchval(_sql, *_args):
        return 2

    monkeypatch.setattr(fleet, "resolve_target", resolve_target)
    monkeypatch.setattr(schedules.db, "fetchone", fetchone)
    monkeypatch.setattr(schedules.db, "fetchval", fetchval)

    preview = asyncio.run(schedules.compute_preview({"all": True}, SELECTION))
    updates, affected, kernels = _expected()
    assert (updates, affected, kernels) == (4, 3, 1)
    assert preview == {"hosts": 3, "updates": 4, "affected": 3, "reboot_hosts": 3}
    assert len(queries) == 2
