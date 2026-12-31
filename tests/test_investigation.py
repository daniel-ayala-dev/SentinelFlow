import time

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from windows_investigation import Inspector, prepare_decoys

AUTH = {"Authorization": "Bearer test"}
VIEW = "/api/overview?scope=agents"
LOG = "/api/logs?scope=agents&kind=decoy"


def now():
    return int(time.time() * 1000)


def normal():
    return {
        "kind": "metrics",
        "platform": "Windows",
        "host": "local-host",
        "sample": {"cpu": 8, "network": 0, "memory": 37, "disk": 60},
    }


def decoy(record=1, target="folder", age=0):
    return {
        "target": target,
        "record": record,
        "at": now() - age * 1000,
        "app": "review.exe",
        "parent": "editor.exe",
    }


def image(**values):
    return {
        "app": "review.exe",
        "location": "downloads",
        "signature": "no_embedded",
        "sha256": "a" * 64,
        "ram": 34,
        "tcp": 0,
        "cpu": None,
        "count": 1,
        **values,
    }


def batch(*events, images=None, age=0):
    return {
        "kind": "investigation",
        "platform": "Windows",
        "host": "local-host",
        "investigation": {
            "checked": now() - age * 1000,
            "state": "armed",
            "policy": "existing",
            "dropped": 0,
            "events": list(events),
            "snapshot": None if images is None else {"at": now(), "total": len(images), "images": images},
        },
    }


def send(c, r):
    x = c.post("/api/ingest", headers=AUTH, json=r)
    assert x.status_code == 202, x.text
    return x.json()["incidents"]


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_TOKEN", "test")
    monkeypatch.delenv("REDIS_URL", raising=False)
    with TestClient(create_app("sqlite:///" + (tmp_path / "private.db").as_posix(), periodic=False)) as c:
        send(c, normal())
        yield c


def test_distinct_read_access_no_duplicates_and_no_sample_side_effects(client):
    first = client.get(VIEW).json()["hosts"][0]
    access = decoy()
    read = {**decoy(2, "keys"), "image": image()}
    case_ids = send(client, batch(access, read, access))
    assert len(case_ids) == 2
    assert not send(client, batch(read))
    view = client.get(VIEW).json()
    assert {i["severity"] for i in view["incidents"]} == {"Medium", "High"}
    h = view["hosts"][0]
    assert h["seen"] == first["seen"] and h["sample"] == first["sample"]
    assert h["investigation"]["state"] == "armed"
    assert len(client.get(LOG).json()) == 2
    assert len(client.get("/api/programs?app=review.exe").json()) == 2
    assert not client.get("/api/programs?app=view.exe").json()
    details = client.get(f"/api/investigations/{case_ids[0]}").json()
    assert details["link"] == "process" and details["image"]["ram"] == 34
    assert {r["link"] for r in details["timeline"]} == {"audit", "name"}
    assert not client.get("/api/logs?scope=lab&kind=decoy").json()
    assert "investigation" not in client.get("/api/overview").text


def defender(age=0):
    return {
        **normal(),
        "windows": [
            {
                "channel": "defender",
                "state": "connected",
                "checked": now(),
                "events": [{"record": 3, "at": now() - age * 1000, "level": 2, "code": 1116}],
            }
        ],
    }


@pytest.mark.parametrize("reverse", [True, False])
def test_correlates_both_orders_by_event_time(client, reverse):
    sequence = [batch(decoy(5, "passwords")), defender(25)]
    for r in reversed(sequence) if reverse else sequence:
        send(client, r)
    for r in sequence:
        assert not send(client, r)
    incidents = client.get(VIEW).json()["incidents"]
    assert len(incidents) == 3
    case = next(i for i in incidents if i["kind"] == "security_cluster")
    detail = client.get("/api/investigations/" + str(case["id"])).json()
    assert {x["kind"] for x in detail["timeline"]} == {"win_defender", "decoy"}
    assert {x["link"] for x in detail["timeline"]} == {"time"}


def test_out_of_window_and_stale_coverage(client):
    send(client, defender(180))
    send(client, batch(decoy(), decoy(5, "keys", age=600), age=35))
    view = client.get(VIEW).json()
    assert view["hosts"][0]["investigation"]["state"] == "stale"
    assert {i["kind"] for i in view["incidents"]} == {"defender_threat", "decoy_folder"}


def test_compound_image_risk_and_matching_limits(client):
    assert not send(
        client, batch(images=[image(), image(tcp=12, location="windows"), image(tcp=1, signature="valid")])
    )
    time.sleep(0.01)
    assert len(send(client, batch(images=[image(tcp=3)]))) == 1
    time.sleep(0.01)
    assert not send(client, batch(images=[image(tcp=3)]))
    assert client.get(VIEW).json()["incidents"][0]["kind"] == "binary_network"
    time.sleep(0.01)
    assert len(send(client, batch(images=[image(signature="mismatch")]))) == 1


def test_only_sanitized_metadata(client):
    for bad in [
        batch({**decoy(), "path": "private"}),
        batch({**decoy(), "pid": 1}),
        batch({**decoy(), "image": image(app="other.exe")}),
        batch(images=[image(tcp=-1)]),
        {**batch(), "host": "another"},
        {**batch(), "platform": "Linux"},
        {**batch(), "message": "secret"},
    ]:
        assert client.post("/api/ingest", headers=AUTH, json=bad).status_code == 422
    assert client.post("/api/ingest", json=batch()).status_code == 401
    sensor = Inspector()
    assert "pid" not in sensor.enrich({**decoy(), "pid": 2147483646})


def test_canary_never_overwrites(tmp_path):
    prepare_decoys(tmp_path)
    path = tmp_path / "Access Keys" / "passwords.txt"
    assert "SF_DECOY" in path.read_text()
    path.write_text("owned")
    with pytest.raises(FileExistsError):
        prepare_decoys(tmp_path)
    assert path.read_text() == "owned"


def test_login_correlation_requires_matching_origin_and_preserves_evidence(client):
    events = [
        {"at": now() - 5000, "record": i + 1, "level": 0, "code": 4625, "source": f"192.0.2.{i + 1}"}
        for i in range(5)
    ]

    def report(rows):
        return {
            **normal(),
            "windows": [{"channel": "security", "checked": now(), "state": "connected", "events": rows}],
        }

    send(client, report(events))
    send(client, batch(decoy()))
    view = client.get(VIEW).json()
    assert view["hosts"][0]["windows"]["security"]["count"] == 6
    assert {i["kind"] for i in view["incidents"]} == {"decoy_folder"}
    send(client, report([{**events[0], "record": i + 10} for i in range(4)]))
    view = client.get(VIEW).json()
    cluster = next(i for i in view["incidents"] if i["kind"] == "security_cluster")
    details = client.get("/api/investigations/" + str(cluster["id"])).json()
    assert {e["kind"] for e in details["timeline"] if e["id"] in details["signals"]} == {"win_login", "decoy"}
