import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from threading import Event

import pytest
from fastapi.testclient import TestClient

from backend.behavior import DAY, assess
from backend.main import create_app
from behavior_sensor import BehaviorSensor

AUTH = {"Authorization": "Bearer local-test"}
VIEW = "/api/overview?scope=agents"
LOGS = "/api/logs?scope=agents&kind="


def start(i, app="notes.exe", parent="editor.exe", age=0):
    return {
        "app": app,
        "parent": parent,
        "at": int((time.time() - age) * 1000),
        "hour": 7,
        "ref": f"{i:016x}",
    }


def item(tag="a", enabled=True, mode="inline", last=0, source="task"):
    return {
        "app": "helper.exe",
        "source": source,
        "mode": mode,
        "ref": "123456789abc",
        "tag": tag * 32,
        "last": last,
        "enabled": enabled,
        "hour": 7,
    }


def report(starts=(), plans=None, age=0, state="connected"):
    checked = int((time.time() - age) * 1000)
    return {
        "kind": "metrics",
        "host": "local-host",
        "platform": "Windows",
        "sample": {"cpu": 16, "disk": 40, "memory": 67, "network": 1},
        "behavior": {
            "state": "connected",
            "checked": checked,
            "dropped": 0,
            "starts": list(starts),
            "plans": {"checked": checked, "state": state, "items": plans} if plans is not None else None,
        },
    }


def send(client, **kw):
    response = client.post("/api/ingest", headers=AUTH, json=report(**kw))
    assert response.status_code == 202
    return response.json()["incidents"]


@pytest.fixture
def lab(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_TOKEN", "local-test")
    monkeypatch.delenv("REDIS_URL", raising=False)
    return "sqlite:///" + (tmp_path / "test.db").as_posix()


def test_same_program_modified_command_and_recovery(lab):
    with TestClient(create_app(lab, periodic=False)) as c:
        assert not send(c, plans=[item()], age=90)
        assert not send(c, plans=[], age=80, state="partial")
        assert not send(c, plans=[item()], age=60)
        assert not c.get(LOGS + "behavior").json()
    with TestClient(create_app(lab, periodic=False)) as c:
        assert len(send(c, plans=[item("b")], age=30)) == 1
        assert not send(c, plans=[item("b")], age=20)
        assert not send(c, plans=[item("a")], age=40)
        view = c.get(VIEW).json()
        assert view["incidents"][0]["kind"] == "launch_script"
        assert "Modified" in view["incidents"][0]["evidence"]
        assert "b" * 32 not in c.get(VIEW).text and "b" * 32 not in c.get(LOGS + "behavior").text
        assert len(c.get(LOGS + "behavior_alert").json()) == 1
        assert not send(c, plans=[], age=10)
        assert len(c.get(LOGS + "behavior").json()) == 2


def test_ordinary_startup_change_and_task_activity(lab):
    with TestClient(create_app(lab, periodic=False)) as c:
        assert not send(c, plans=[item()], age=50)
        last = int((time.time() - 20) * 1000)
        assert len(send(c, plans=[item(last=last), item(source="run", mode="app")])) == 1
        assert c.get(VIEW).json()["incidents"][0]["kind"] == "launch_change"
        assert len(c.get(LOGS + "task_launch").json()) == 1
        assert not c.get(LOGS + "task_launch").json()[0]["anomaly"]


def test_burst_dedup_chain_and_isolation(lab):
    with TestClient(create_app(lab, periodic=False)) as c:
        first = [start(i, app="cmd.exe", age=i) for i in range(7)]
        assert not send(c, starts=first)
        assert not send(c, starts=first)
        assert len(send(c, starts=[start(8, app="cmd.exe")])) == 1
        assert len(send(c, starts=[start(9, app="powershell.exe", parent="winword.exe")])) == 1
        v = c.get(VIEW).json()
        assert {i["kind"] for i in v["incidents"]} == {"process_chain", "process_burst"}
        assert len(c.get(LOGS + "behavior").json()) == 9
        assert not c.get("/api/logs?scope=lab&kind=behavior").json()
        assert "behavior" not in c.get("/api/overview?scope=lab").text
        assert v["hosts"][0]["behavior"]["programs"] == 2
        assert not send(c, starts=[start(10, "cmd.exe", "chrome.exe", age=360)], age=360)
        assert c.get(VIEW).json()["hosts"][0]["behavior"]["state"] == "stale"


def test_context_and_time_require_history_and_handle_midnight():
    now = 10 * DAY
    history = [[now - (i + 1) * DAY, 23, "editor.exe"] for i in range(8)]
    assert not assess("notes.exe", "new.exe", 8, now, history[:7])[0]
    assert not assess("notes.exe", "editor.exe", 1, now, history)[0]
    assert assess("notes.exe", "editor.exe", 8, now, history)[0] == "process_shift"
    assert assess("notes.exe", "new.exe", 23, now, history)[0] == "process_shift"
    assert not assess("notes.exe", "unknown", 23, now, history)[0]
    assert (
        assess("notes.exe", "launcher.exe", 9, now, [[now - 5, 9, "launcher.exe"]] * 14)[0] == "process_burst"
    )
    assert not assess("browser.exe", "browser.exe", 9, now, [[now - 5, 9, "browser.exe"]] * 25)[0]


def test_privacy_rejects_raw_command_lines_and_foreign_hosts(lab):
    with TestClient(create_app(lab, periodic=False)) as c:
        for bad in (
            report(starts=[{**start(1), "command": "private"}]),
            report(starts=[start(1, "C:/private/app.exe")]),
            report(plans=[{**item(), "arguments": "private"}]),
            {**report(), "host": "different"},
        ):
            assert c.post("/api/ingest", headers=AUTH, json=bad).status_code == 422


def test_local_sensor_parent_tracking_and_acknowledgement():
    sensor = BehaviorSensor()
    packet = {
        "channel": "starts",
        "state": "connected",
        "checked": 10000,
        "events": [
            {"at": 1200, "pid": 50, "parent": 20, "app": "test.exe"},
            {"at": 1000, "pid": 20, "parent": 10, "app": "parent.exe"},
        ],
    }
    sensor.accept(packet)
    sent = sensor.pending()
    assert sent["starts"][1]["parent"] == "parent.exe"
    assert "pid" not in str(sent)
    sensor.accept({**packet, "events": [{"at": 1100, "pid": 99, "parent": 50, "app": "folder/secret.exe"}]})
    sensor.acknowledge(sent)
    row = sensor.pending()["starts"][0]
    assert row["parent"] == "unknown" and row["app"] == "other"


def test_sampled_to_live_transition_avoids_duplicate_launch():
    sensor = BehaviorSensor()
    sensor.last_trace = float("-inf")
    entry = {"at": 4000, "pid": 77, "parent": 1, "app": "sample.exe"}
    packet = {"channel": "starts", "state": "sampled", "checked": 4200, "events": [entry]}
    sensor.accept(packet)
    assert sensor.pending()["state"] == "sampled"
    sensor.accept({**packet, "state": "connected", "events": [{**entry, "at": 4001}]})
    sensor.accept(packet)
    assert sensor.pending()["state"] == "connected"
    assert len(sensor.pending()["starts"]) == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows file locking")
def test_local_agent_switches_only_sampled_instance(monkeypatch, tmp_path):
    import windows_agent

    ready = Event()
    started = []

    def fake_main(args, *, stop_requested, windows_feed, **kwargs):
        started.append(windows_feed)
        if windows_feed == (False, True):
            ready.set()
            until = time.monotonic() + 5
            while time.monotonic() < until and not stop_requested():
                time.sleep(0.05)
            assert stop_requested()
        return 0

    monkeypatch.setattr(windows_agent, "ROOT", tmp_path)
    monkeypatch.setattr(windows_agent, "WindowsFeed", lambda *args: nullcontext(args))
    monkeypatch.setattr(windows_agent.agent, "main", fake_main)
    with ThreadPoolExecutor(max_workers=1) as worker:
        first = worker.submit(windows_agent.run, sampled=True)
        assert ready.wait(3)
        assert windows_agent.run(sampled=True) == 0
        assert windows_agent.run(behavior=True) == 0
        assert first.result() == 0
    assert started == [(False, True), (True, True)]
    assert not (tmp_path / ".local-agent.sampled").exists()
