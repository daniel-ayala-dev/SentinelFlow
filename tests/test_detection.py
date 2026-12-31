import json
import random

from agent import parse_event, read_new_lines
from backend.detection import Baseline, Finding, LoginWindow, correlate, descendants, prioritize
from backend.models import Sample


def test_bfs_cycle_diamond_and_disconnected_node():
    graph = {"a": ["d"], "b": ["a"], "c": ["a"], "d": ["b", "c"], "e": []}
    assert descendants(graph, "a") == ["b", "c", "d"]
    failures = [Finding("service", name, "") for name in ["a", "c", "d", "e"]]
    roots = list(correlate(graph, failures))
    assert [(f.host, f.affected) for f in roots] == [("a", ["c", "d"]), ("e", [])]


def test_only_observed_descendants_correlate():
    graph = {"db": [], "api": ["db"], "frontend": ["api"], "unrelated": []}
    failures = [
        Finding("service", "frontend", ""),
        Finding("database", "db", ""),
        Finding("service", "unrelated", ""),
    ]
    roots = list(correlate(graph, failures))
    assert roots[0].host == "db"
    assert roots[0].affected == ["frontend"]
    assert len(roots) == 2


def test_queue_is_stable_by_severity():
    cases = [Finding(kind, "h", "") for kind in ["cpu", "outage", "memory", "auth"]]
    assert [f.kind for f in prioritize(cases)] == ["outage", "cpu", "auth", "memory"]


def test_window_expires_exactly_at_five_minutes():
    tracker = LoginWindow()
    for i in range(5):
        assert tracker.record("A", i) == i + 1
    assert tracker.record("B", 3) == 1
    assert tracker.record("A", 300) == 5
    tracker.expire(600)
    assert not tracker.failures


def test_isolation_forest_and_bounded_memory():
    model = Baseline()
    rng = random.Random(31)
    for i in range(135):
        model.learn(
            Sample(
                cpu=rng.gauss(30, 2), memory=rng.gauss(40, 3), disk=rng.gauss(50, 1), network=rng.gauss(6, 1)
            )
        )
    assert len(model.samples) == 120
    assert not model.assess("host", Sample(cpu=32, memory=40, disk=49, network=7))
    result = model.assess("host", Sample(cpu=71, memory=81, disk=84, network=15))
    assert result and "Isolation Forest" in result[0].evidence
    assert model.samples[-1] == [32, 40, 49, 7]


def test_sustained_memory_pressure_does_not_hide_other_channels():
    model = Baseline()
    for i in range(33):
        signals = model.assess("host", Sample(cpu=18 + i % 5, memory=96, disk=87, network=0.1 + i % 3))
        assert [s.kind for s in signals] == ["memory"]
    assert all(row[1] is None for row in model.samples)
    assert model.status()["features"] == ["CPU", "disk", "network"]
    assert model.status()["trained_on"] == 32
    signals = model.assess("host", Sample(cpu=95, memory=96, disk=94, network=900))
    assert {s.kind for s in signals} == {"cpu", "memory", "disk", "network"}
    assert len(model.samples) == 33
    for _ in range(33):
        model.assess("host", Sample(cpu=20, memory=71, disk=87, network=1))
    assert model.status()["features"] == ["CPU", "memory", "disk", "network"]


def test_log_parser_filters_wazuh_and_preserves_partial_line(tmp_path):
    record = {
        "rule": {"groups": ["authentication_failed"]},
        "data": {"srcip": "192.0.2.22"},
        "full_log": "sensitive",
    }
    expected = {"kind": "auth_failure", "source": "192.0.2.22", "message": "Authentication failed"}
    assert parse_event(json.dumps(record)) == expected
    win = {"data": {"win": {"system": {"eventID": "4625"}, "eventdata": {"ipAddress": "192.0.2.22"}}}}
    assert parse_event(json.dumps(win)) == expected
    file = tmp_path / "input.log"
    file.write_bytes(b'invalid\n{"kind":"info"')
    cursor, rows = read_new_lines(file, None)
    assert not rows
    with file.open("ab") as handle:
        handle.write(b',"message":"ok"}\n')
    assert read_new_lines(file, cursor)[1] == [{"kind": "info", "message": "ok"}]
