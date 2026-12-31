from collections import deque
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import agent
import windows_memory
from backend import analysis, memory
from backend.main import create_app
from backend.models import MemoryProfile

AGENT = {"Authorization": "Bearer test-only"}
DASH = {"X-Sentinel": "dashboard"}
VM = {"cache_mib": 4600, "available_mib": 6400, "total_mib": 7800, "inactive_mib": 4000}


def payload(name="vmmemWSL", usage=95, size=6100):
    return {
        "kind": "metrics",
        "host": "local-host",
        "platform": "Windows",
        "sample": {"cpu": 15, "memory": usage, "disk": 50, "network": 1},
        "memory_profile": {
            "available_mib": (100 - usage) * 160,
            "total_mib": 16000,
            "apps": [{"name": name, "mib": size, "count": 1}],
        },
    }


def test_group_private_working_sets():
    mib = windows_memory.MIB
    readings = [
        ("_Total", 7000 * mib),
        ("Idle", 100 * mib),
        ("Chrome", 300 * mib),
        ("chrome#1", 400 * mib),
        ("X:/path", 800 * mib),
        ("hidden\ntext", 500 * mib),
        ("vmmemWSL", 6000 * mib),
        ("app", 0),
        *((f"task{i}", i * mib) for i in range(10)),
    ]
    groups = windows_memory.top_apps(readings)
    assert len(groups) == 5
    assert [g["name"] for g in groups] == ["vmmemWSL", "Chrome", "task9", "task8", "task7"]
    assert groups[1] == {"name": "Chrome", "mib": 700, "count": 2}


def test_vm_requires_local_wsl_and_usable_fields(monkeypatch):
    monkeypatch.setattr(memory.platform, "release", lambda: "plain-linux")
    assert memory.wsl_memory() is None
    monkeypatch.setattr(memory.platform, "release", lambda: "6.18-microsoft-standard-WSL2")
    raw = "MemTotal: 8192000 kB\nMemAvailable: 6050000 kB\nCached: 2048000 kB\nShmem: 102400 kB\nInactive(file): 1740800 kB"
    monkeypatch.setattr(memory.Path, "read_text", lambda *a, **kw: raw)
    assert memory.wsl_memory()["cache_mib"] == 1900
    raw = "MemTotal: N/A"
    assert memory.wsl_memory() is None


@pytest.mark.parametrize("vm", [None, {**VM, "available_mib": 300}, {**VM, "inactive_mib": 500}])
def test_insufficient_evidence_does_not_blame_cache(vm):
    title, _, _ = memory.guidance(6100, 16000, "vmmemWSL", vm)
    assert title == "WSL is the largest consumer"


def test_trend_and_reset():
    history = deque(maxlen=7)
    for i in range(8):
        profile = MemoryProfile(**payload("chrome", 95, 2000 + 100 * i)["memory_profile"])
        result = memory.diagnose(history, profile, 95, 10 * i)
    assert result["consecutive"] == 7
    assert result["trend"] == {"seconds": 60, "delta_mib": 600}
    assert "growing" in result["steps"][-1] and result["title"] == "Browser memory"
    assert memory.diagnose(history, profile, 95, 150)["trend"] is None
    assert memory.guidance(2500, 16000, "MsMpEng", None)[0] == "Windows services"
    assert memory.guidance(800, 16000, "chrome", None)[0] == "Distributed usage"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_TOKEN", "test-only")
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    monkeypatch.setattr(memory, "wsl_memory", lambda: VM)
    return "sqlite:///" + (tmp_path / "lab.db").as_posix()


def test_incident_retains_last_high_reading_and_isolates_diagnostics(lab, monkeypatch):
    url = "/api/overview?scope=agents"
    with TestClient(create_app(lab, periodic=False)) as client:

        def submit(data):
            response = client.post("/api/ingest", json=data, headers=AGENT)
            assert response.status_code == 202
            return response.json()["incidents"]

        ids = submit(payload())
        assert len(ids) == 1 and submit(payload(usage=90)) == ids
        view = client.get(url).json()
        saved = view["incidents"][0]["memory"]
        assert saved == view["hosts"][0]["memory"] and saved["consecutive"] == 2
        assert "cache" in saved["title"] and "autoMemoryReclaim" in saved["steps"][1]
        for path in (
            "/api/overview",
            "/api/logs?scope=agents",
            "/metrics",
            "/api/hosts/local-host?scope=agents",
        ):
            assert "vmmemWSL" not in client.get(path).text
        assert submit(payload(usage=70)) == []
        view = client.get(url).json()
        assert view["hosts"][0]["memory"]["high"] is False
        assert view["incidents"][0]["memory"] == saved
        assert submit(payload(usage=87)) == []
        advice = client.get(url).json()["hosts"][0]["memory"]
        assert not advice["high"] and "cache" in advice["title"] and advice["steps"]
        before = f"/api/analysis?scope=agents&incident_id={ids[0]}"
        assert "vmmemWSL" in client.post(before, headers=DASH).json()["text"]
        monkeypatch.setenv("OLLAMA_MODEL", "test")

        def generate(url, **kwargs):
            assert "vmmemWSL" not in str(kwargs) and "local-host" not in str(kwargs)
            return analysis.httpx.Response(
                200, request=analysis.httpx.Request("POST", url), json={"response": "Check usage."}
            )

        monkeypatch.setattr(analysis.httpx, "post", generate)
        report = client.post(before, headers=DASH).json()
        assert report["text"].startswith("Check usage.") and "vmmemWSL" in report["text"]
        basic = payload(usage=65)
        del basic["memory_profile"]
        submit(basic)
        assert "memory" not in client.get(url).json()["hosts"][0]
    with TestClient(create_app(lab, periodic=False)) as client:
        assert client.get(url).json()["incidents"][0]["memory"] == saved
        assert "memory" not in client.get(url).json()["hosts"][0]
        client.patch("/api/incidents/" + str(ids[0]), headers=DASH, json={"status": "Resolved"})
        client.post("/api/ingest", headers=AGENT, json=payload("chrome"))
        rows = client.get(url).json()["incidents"]
        assert rows[0]["memory"]["title"] == "Browser memory" and rows[1]["memory"] == saved


def test_profile_rejects_excess_data_and_wrong_hosts(lab):
    with TestClient(create_app(lab, periodic=False)) as client:
        p = payload()
        apps = p["memory_profile"]["apps"]
        for bad in (
            {**p, "host": "other"},
            {**p, "kind": "info"},
            payload("C:\\secret"),
            {**p, "memory_profile": {**p["memory_profile"], "apps": apps * 6}},
            {**p, "memory_profile": {**p["memory_profile"], "available_mib": 5000}},
            {**p, "memory_profile": {**p["memory_profile"], "command": "secret"}},
        ):
            assert client.post("/api/ingest", headers=AGENT, json=bad).status_code == 422


def test_existing_incident_gets_current_advice_without_backdating(lab):
    with TestClient(create_app(lab, periodic=False)) as client:
        original = payload()
        del original["memory_profile"]
        response = client.post("/api/ingest", headers=AGENT, json=original)
        incident_id = response.json()["incidents"][0]
        reading = payload(usage=82)
        client.post("/api/ingest", headers=AGENT, json=reading)
        view = client.get("/api/overview?scope=agents").json()
        assert "memory" not in view["incidents"][0]
        assert view["hosts"][0]["memory"]["steps"]
        report = f"/api/analysis?scope=agents&incident_id={incident_id}"
        assert "Current reading · 82%" in client.post(report, headers=DASH).json()["text"]
        client.patch(f"/api/incidents/{incident_id}", headers=DASH, json={"status": "Resolved"})
        client.post("/api/ingest", headers=AGENT, json=reading)
        view = client.get("/api/overview?scope=agents").json()
        assert not view["hosts"][0]["memory"]["steps"]
        assert "vmmemWSL" not in client.post(report, headers=DASH).json()["text"]


def test_counter_failure_preserves_heartbeat(monkeypatch):
    sent = []
    monkeypatch.setattr(agent, "docker_target", lambda _: ("http://127.0.0.1:8000", "test"))
    monkeypatch.setattr(agent, "network_bytes", lambda: 0)
    monkeypatch.setattr(agent, "sample", lambda *args: (0, payload()["sample"], None))
    monkeypatch.setattr(agent.time, "sleep", lambda _: None)

    def broken(_):
        raise OSError("counter unavailable")

    def post(url, json):
        sent.append(json)
        return agent.httpx.Response(200, request=agent.httpx.Request("POST", url))

    monkeypatch.setattr(agent.httpx, "Client", lambda **k: nullcontext(SimpleNamespace(post=post)))
    assert agent.main(["--docker-local", "--once"], memory_reader=broken) == 0
    assert len(sent) == 1 and "memory_profile" not in sent[0]
    with pytest.raises(SystemExit):
        agent.main(["--url", "https://example.invalid", "--once"], memory_reader=broken)
