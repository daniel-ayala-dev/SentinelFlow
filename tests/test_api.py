import sys
import time
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

import agent
from backend import analysis
from backend.main import create_app
from backend.models import Host, Report

DASHBOARD = {"X-Sentinel": "dashboard"}
AGENT = {"Authorization": "Bearer test-only"}


@pytest.fixture(scope="module")
def client():
    env = pytest.MonkeyPatch()
    env.setenv("AGENT_TOKEN", "test-only")
    env.delenv("REDIS_URL", raising=False)
    env.delenv("OLLAMA_MODEL", raising=False)
    try:
        with TestClient(create_app("sqlite:///:memory:", periodic=False)) as c:
            yield c
    finally:
        env.undo()


def submit(client, host, kind, **payload):
    r = client.post("/api/ingest", headers=AGENT, json=dict(host=host, kind=kind, **payload))
    assert r.status_code == 202
    return r.json()["incidents"]


def overview(client, scope="lab"):
    return client.get("/api/overview", params={"scope": scope}).json()


def test_overview_and_history(client):
    report = overview(client)
    assert len(report["hosts"]) == 24
    assert len(report["series"]) == 96
    assert len(client.get("/api/hosts/db-prod-01").json()) == 48
    assert client.get("/api/overview?hours=3").status_code == 422
    assert client.get("/api/overview?scope=agents").json()["hosts"] == []
    assert "sentinelflow_online_hosts" in client.get("/metrics").text


def test_invalid_ingestion_and_cross_site(client):
    sample = {"kind": "info", "host": "a"}
    assert client.post("/api/ingest", json=sample).status_code == 401
    assert client.post("/api/ingest", json={"host": "a", "kind": "metrics"}, headers=AGENT).status_code == 422
    assert (
        client.post("/api/ingest", json={"host": "a", "kind": "auth_failure"}, headers=AGENT).status_code
        == 422
    )
    assert (
        client.post("/api/simulations/cpu", headers={**DASHBOARD, "Sec-Fetch-Site": "cross-site"}).status_code
        == 403
    )


@pytest.mark.parametrize(
    "scenario,signals",
    [
        ("database", 11),
        ("auth", 47),
        ("outage", 1),
        ("cpu", 1),
        ("memory", 1),
        ("network", 1),
        ("service", 1),
        ("normal", 12),
    ],
)
def test_scenarios(client, scenario, signals):
    trial = client.post("/api/simulations/" + scenario, headers=DASHBOARD).json()
    assert trial["expected"] == trial["detected"] == int(scenario != "normal")
    assert trial["false_positives"] == 0
    assert trial["duration_ms"] >= 0 and trial["events"] == signals
    if trial["detected"]:
        assert len(trial["incidents"]) == 1
        i = next(i for i in overview(client)["incidents"] if i["id"] == trial["incidents"][0])
        assert i["kind"] == scenario
        if scenario == "database":
            assert i["host"] == "db-prod-01" and len(i["affected"]) == 10
        if scenario == "auth":
            assert "47" in i["evidence"]


def test_status_notes_and_pagination(client):
    incident = overview(client)["incidents"][0]
    path = "/api/incidents/" + str(incident["id"])
    assert client.patch(path, headers=DASHBOARD, json={"status": "invalid"}).status_code == 422
    assert client.patch(path, headers=DASHBOARD, json={"note": " "}).status_code == 422
    result = client.patch(path, headers=DASHBOARD, json={"status": "Resolved", "note": "reviewed"}).json()
    assert result["history"][-1]["note"] == "reviewed"
    assert overview(client)["incidents"][0]["status"] == "Resolved"
    first = client.get("/api/logs").json()
    second = client.get("/api/logs", params={"before": first[-1]["id"]}).json()
    assert len(first) == len(second) == 100
    keys = [(e["ts"], e["id"]) for e in first + second]
    assert keys == sorted(set(keys), reverse=True)
    assert all(e["anomaly"] for e in client.get("/api/logs?kind=anomalies").json())


def test_source_isolation_and_grouping(client):
    for ip in ("192.0.2.43", "192.0.2.44"):
        for _ in range(4):
            assert not submit(client, "one", "auth_failure", source=ip)
    assert not submit(client, "two", "auth_failure", source="192.0.2.43")
    hit = submit(client, "one", "auth_failure", source="192.0.2.43")
    assert len(hit) == 1
    assert submit(client, "one", "auth_failure", source="192.0.2.43") == hit
    assert "6 failed" in overview(client, "agents")["incidents"][0]["evidence"]
    assert not any(h["name"] == "one" for h in overview(client)["hosts"])


def test_agent_failure_correlation_and_timeout(client):
    submit(client, "svc", "service_error", dependencies=["data"])
    submit(client, "data", "db_error")
    submit(client, "ui", "service_error", dependencies=["svc"])
    rows = [
        i
        for i in overview(client, "agents")["incidents"]
        if i["host"] in ("ui", "data", "svc") and i["status"] != "Resolved"
    ]
    assert len(rows) == 1 and set(rows[0]["affected"]) == {"ui", "svc"}
    submit(client, "idle", "info")
    ops = client.app.state.ops
    with Session(ops.engine) as db, db.begin():
        db.get(Host, ("agents", "idle")).seen = time.time() - 65
    ops.tick()
    assert any(i["host"] == "idle" and i["kind"] == "outage" for i in overview(client, "agents")["incidents"])


def test_filtered_analysis_and_fallback(client, monkeypatch):
    submit(client, "internal-host", "db_error", message="private log content")
    assert client.post("/api/analysis?scope=agents", headers=DASHBOARD).json()["mode"] == "Local guidance"
    monkeypatch.setenv("OLLAMA_MODEL", "test-model")

    def fake(url, **kwargs):
        assert "internal-host" not in str(kwargs) and "private log content" not in str(kwargs)
        assert "192.0.2." not in str(kwargs)
        return analysis.httpx.Response(
            200, json={"response": "Review availability."}, request=analysis.httpx.Request("POST", url)
        )

    monkeypatch.setattr(analysis.httpx, "post", fake)
    assert (
        client.post("/api/analysis?scope=agents", headers=DASHBOARD).json()["text"] == "Review availability."
    )


def test_recovery_and_idempotent_receipts(tmp_path, monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setenv("AGENT_TOKEN", "test-only")
    db = "sqlite:///" + (tmp_path / "restart.db").as_posix()
    with TestClient(create_app(db, periodic=False)) as c:
        for _ in range(4):
            submit(c, "restart", "auth_failure", source="192.0.2.30")
        c.app.state.ops.ingest([Report(host="agent", kind="info")], receipt="11-0")
    with TestClient(create_app(db, periodic=False)) as c:
        assert len(submit(c, "restart", "auth_failure", source="192.0.2.30")) == 1
        assert c.app.state.ops.ingest([Report(host="agent", kind="info")], receipt="11-0") == {
            "duplicate": True
        }


def test_docker_agent_only_reads_its_token_and_local_port(tmp_path):
    conf = tmp_path / ".env"
    conf.write_text("SENTINEL_PORT=8010\nAGENT_TOKEN=test-only\n", encoding="utf-8")
    assert agent.docker_target(conf) == ("http://127.0.0.1:8010", "test-only")
    conf.write_text("SENTINEL_PORT=8000@example.invalid\n", encoding="utf-8")
    with pytest.raises(ValueError):
        agent.docker_target(conf)


def test_threshold_does_not_block_ml_or_live_metrics(client):
    name = "under-load"
    reading = {"cpu": 20, "memory": 96, "disk": 87, "network": 0.2}
    for _ in range(33):
        submit(client, name, "metrics", sample=reading)

    def model():
        return next(h for h in overview(client, "agents")["hosts"] if h["name"] == name)["baseline"]

    assert model()["trained_on"] == 32
    assert model()["features"] == ["CPU", "disk", "network"]
    assert len(submit(client, name, "metrics", sample={**reading, "network": 950})) == 2
    assert model()["samples"] == 33
    ops = client.app.state.ops
    with ops.lock, Session(ops.engine) as db:
        ops.restore(db, time.time())
    assert model()["samples"] == 33
    submit(client, name, "metrics", sample=reading)
    assert model()["features"] == ["CPU", "disk", "network"]
    metrics = client.get("/metrics").text
    assert 'sentinelflow_agent_utilization_percent{host="under-load",resource="memory"} 96.0' in metrics
    assert 'sentinelflow_agent_network_bits_per_second{host="under-load"} 200000.0' in metrics
    submit(client, name, "down")
    assert 'host="under-load"' not in client.get("/metrics").text


def test_agent_delivery_without_collecting_host_telemetry(client, monkeypatch):
    monkeypatch.setattr(
        sys, "argv", ["agent.py", "--host", "example-host", "--once", "--depends-on", "storage"]
    )
    monkeypatch.setattr(agent.socket, "gethostname", lambda: "fake")
    monkeypatch.setattr(agent.platform, "system", lambda: "Windows")
    monkeypatch.setattr(agent.psutil, "cpu_percent", lambda: 27)
    monkeypatch.setattr(agent.psutil, "virtual_memory", lambda: SimpleNamespace(percent=33))
    monkeypatch.setattr(agent.psutil, "disk_usage", lambda _: SimpleNamespace(percent=48))
    monkeypatch.setattr(agent, "network_bytes", lambda: 120)

    def session(headers, **_):
        assert headers == AGENT
        return nullcontext(
            SimpleNamespace(post=lambda url, json: client.post("/api/ingest", headers=headers, json=json))
        )

    monkeypatch.setattr(agent.httpx, "Client", session)
    assert agent.main() == 0
    host = next(h for h in overview(client, "agents")["hosts"] if h["name"] == "example-host")
    assert host["sample"] == {"cpu": 27, "memory": 33, "disk": 48, "network": 0}
    assert host["dependencies"] == ["storage"]
