import time

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from windows_feed import WindowsFeed

AGENT = {"Authorization": "Bearer test-only"}
LIVE = "/api/overview?scope=agents"
LOGS = "/api/logs?scope=agents&kind="


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("AGENT_TOKEN", "test-only")
    monkeypatch.delenv("REDIS_URL", raising=False)
    with TestClient(create_app("sqlite:///:memory:", periodic=False)) as c:
        yield c


def record(code, number, age=0, level=4, **kwargs):
    return dict(code=code, record=number, at=int((time.time() - age) * 1000), level=level, **kwargs)


def batch(channel, events, state="connected", age=0):
    return {"channel": channel, "state": state, "checked": int((time.time() - age) * 1000), "events": events}


def metrics(*windows):
    return {
        "kind": "metrics",
        "host": "local-host",
        "platform": "Windows",
        "windows": list(windows),
        "sample": {"cpu": 12, "memory": 69, "disk": 62, "network": 1},
    }


def send(client, *batches):
    result = client.post("/api/ingest", headers=AGENT, json=metrics(*batches))
    assert result.status_code == 202
    return result.json()["incidents"]


@pytest.mark.parametrize("source", ["192.0.2.10", None])
def test_event_time_threshold_and_duplicate_records(client, source):
    rows = [record(4625, i, age=5 * i, source=source) for i in range(4)]
    rows.extend([record(4625, 9, age=305, source=source), record(4625, 10, source="192.0.2.9")])
    assert not send(client, batch("security", rows))
    assert not send(client, batch("security", rows))
    assert len(send(client, batch("security", [record(4625, 11, source=source)]))) == 1
    view = client.get(LIVE).json()
    assert view["hosts"][0]["windows"]["security"]["count"] == 7
    assert view["incidents"][0]["kind"] == "auth" and "5 Windows" in view["incidents"][0]["evidence"]
    for kind in ("auth_failure", "security", "win_security", "windows"):
        assert len(client.get(LOGS + kind).json()) == 7
    assert client.get("/api/logs?scope=lab&kind=windows").json() == []


def test_severity_history_and_access_states(client):
    events = [
        batch("security", [], state="denied"),
        batch("defender", [record(1116, 7), record(1117, 8), record(5007, 9)]),
        batch("system", [record(7031, 7, age=1200, level=2), record(41, 8, level=1)]),
        {**batch("tasks", [record(0, 50)]), "visible": 100},
    ]
    assert len(send(client, *events)) == 2
    assert not send(client, *events)
    view = client.get(LIVE).json()
    assert {i["kind"] for i in view["incidents"]} == {"windows_critical", "defender_threat"}
    assert {i["severity"] for i in view["incidents"]} == {"High"}
    assert view["hosts"][0]["windows"]["security"]["state"] == "denied"
    assert view["hosts"][0]["windows"]["tasks"]["visible"] == 100
    assert len(client.get(LOGS + "windows").json()) == 6
    assert len(client.get(LOGS + "win_defender").json()) == 3
    assert len(client.get(LOGS + "win_system").json()) == 2
    assert not client.get(LOGS + "win_task").json()[0]["anomaly"]
    send(client, batch("defender", [], age=61))
    assert client.get(LIVE).json()["hosts"][0]["windows"]["defender"]["state"] == "stale"


def test_automation_and_defender_health(client):
    assert (
        len(
            send(
                client,
                batch("security", [record(4698, 1), record(4702, 2)]),
                batch("defender", [record(5001, 1)]),
            )
        )
        == 2
    )
    assert {i["kind"]: i["severity"] for i in client.get(LIVE).json()["incidents"]} == {
        "automation_change": "Low",
        "defender_health": "High",
    }


def test_no_raw_fields_and_no_other_hosts(client):
    for item in (
        metrics(batch("tasks", [record(0, 1, command="private")])),
        metrics(batch("system", [record(41, 1, source="192.0.2.1")])),
        metrics(batch("security", [record(4625, 1, user="private")])),
        {**metrics(batch("defender", [])), "host": "other"},
        metrics(batch("security", [record(4625, 1)] * 65)),
    ):
        assert client.post("/api/ingest", json=item, headers=AGENT).status_code == 422
    assert client.get(LOGS + "windows").json() == []


def test_acknowledgements_do_not_drop_inflight_data():
    feed = WindowsFeed()
    feed.receive(batch("system", [record(41, 1)]))
    sent = feed.pending()
    assert sent == feed.pending()
    feed.receive(batch("system", [record(41, 2)]))
    feed.acknowledge(sent)
    assert [row["record"] for row in feed.pending()[0]["events"]] == [2]
