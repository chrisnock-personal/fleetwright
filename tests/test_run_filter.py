"""The run page counters filter the host list (fleetwright issue 89). Pure function, no database."""
from fleetwright.views.runs import filter_tasks

TASKS = [{"name": "a", "status": "done"}, {"name": "b", "status": "failed"},
         {"name": "c", "status": "running"}, {"name": "d", "status": "queued"}, {"name": "e", "status": "waiting"}]


def names(rows):
    return [r["name"] for r in rows]


def test_no_filter_keeps_every_host():
    assert names(filter_tasks(TASKS, None)) == ["a", "b", "c", "d", "e"]


def test_each_counter_selects_its_statuses():
    assert names(filter_tasks(TASKS, "done")) == ["a"]
    assert names(filter_tasks(TASKS, "failed")) == ["b"]
    assert names(filter_tasks(TASKS, "running")) == ["c"]
    assert names(filter_tasks(TASKS, "waiting")) == ["d", "e"]


def test_unknown_filter_is_ignored():
    assert names(filter_tasks(TASKS, "bogus")) == ["a", "b", "c", "d", "e"]
