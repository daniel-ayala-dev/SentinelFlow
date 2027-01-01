"""Smoke test for a fresh, disposable Compose stack in CI."""

import json
import os
import time
from urllib.error import URLError
from urllib.request import Request, urlopen

BASE = "http://127.0.0.1:8000"


def load(path, **kwargs):
    with urlopen(Request(BASE + path, **kwargs), timeout=5) as response:
        return json.load(response)


def wait_for_api():
    for _ in range(60):
        try:
            if load("/api/health")["ok"]:
                return
        except (URLError, ConnectionError, TimeoutError):
            # Docker can accept and reset connections before the API starts.
            pass
        time.sleep(1)
    raise RuntimeError("API startup timed out")


def check():
    wait_for_api()
    with urlopen(BASE, timeout=5) as page:
        assert b"SentinelFlow" in page.read()
    result = load(
        "/api/ingest",
        data=json.dumps(
            {
                "kind": "metrics",
                "host": "ci-host",
                "sample": {"cpu": 98, "memory": 30, "disk": 50, "network": 1},
            }
        ).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["AGENT_TOKEN"]},
    )
    assert result["queued"]
    for _ in range(25):
        snapshot = load("/api/overview?scope=agents")
        assert snapshot["queue"] and snapshot["database"] == "postgresql"
        if snapshot["incidents"]:
            assert snapshot["incidents"][0]["kind"] == "cpu"
            print("Redis to PostgreSQL ingestion verified")
            break
        time.sleep(1)
    else:
        raise RuntimeError("The streamed signal was not detected")

    for percent in (95, 70):
        reading = {
            "kind": "metrics",
            "host": "local-host",
            "platform": "Windows",
            "sample": {"cpu": 10, "memory": percent, "disk": 50, "network": 1},
            "memory_profile": {
                "total_mib": 16000,
                "available_mib": 160 * (100 - percent),
                "apps": [{"name": "chrome", "mib": 3800, "count": 7}],
            },
        }
        load(
            "/api/ingest",
            data=json.dumps(reading).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + os.environ["AGENT_TOKEN"],
            },
        )
        for _ in range(25):
            snapshot = load("/api/overview?scope=agents")
            host = next((h for h in snapshot["hosts"] if h["name"] == "local-host"), None)
            if host and host.get("memory", {}).get("percent") == percent:
                assert host["memory"]["high"] == (percent >= 90)
                alerts = [i for i in snapshot["incidents"] if i["kind"] == "memory"]
                assert len(alerts) == 1 and alerts[0]["memory"]["percent"] == 95
                assert alerts[0]["memory"]["title"] == "Browser memory"
                break
            time.sleep(1)
        else:
            raise RuntimeError("Timed out waiting for memory investigation")
    print("Memory evidence, recommendations and recovery verified")

    now = int(time.time() * 1000)
    reading.pop("memory_profile")
    reading["windows"] = [
        {
            "channel": channel,
            "state": "connected",
            "checked": now,
            "events": [
                {"code": code, "level": level, "record": idx + 1, "at": now - idx * 1000}
                for idx in range(amount)
            ],
        }
        for channel, code, level, amount in (
            ("security", 4625, 0, 5),
            ("defender", 1116, 3, 1),
            ("system", 7000, 2, 1),
            ("tasks", 0, 4, 1),
        )
    ]
    for _ in range(2):
        load(
            "/api/ingest",
            data=json.dumps(reading).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + os.environ["AGENT_TOKEN"],
            },
        )
    for _ in range(25):
        history = load("/api/hosts/local-host?scope=agents")
        if len(history) >= 4:
            rows = load("/api/logs?scope=agents&kind=windows")
            assert len(rows) == 8
            overview = load("/api/overview?scope=agents")
            assert {"defender_threat", "auth", "windows_error"} <= {i["kind"] for i in overview["incidents"]}
            print("Windows events, failed sign-ins, Defender alerts and duplicate handling verified")
            break
        time.sleep(1)
    else:
        raise RuntimeError("Timed out waiting for Windows event delivery")

    reading.pop("windows")
    for index in (0, 1):
        reading["behavior"] = {
            "state": "connected",
            "checked": now,
            "dropped": 0,
            "starts": [{"at": now, "hour": 9, "ref": "f" * 16, "app": "cmd.exe", "parent": "winword.exe"}],
            "plans": {
                "state": "connected",
                "checked": now - 1000 + index * 500,
                "items": [
                    {
                        "source": "task",
                        "app": "helper.exe",
                        "ref": "0" * 12,
                        "mode": "app",
                        "enabled": True,
                        "tag": "ab"[index] * 32,
                        "hour": 9,
                        "last": 0,
                    }
                ],
            },
        }
        load(
            "/api/ingest",
            data=json.dumps(reading).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + os.environ["AGENT_TOKEN"],
            },
        )
    for _ in range(25):
        overview = load("/api/overview?scope=agents")
        if {"process_chain", "launch_change"} <= {i["kind"] for i in overview["incidents"]}:
            assert len(load("/api/logs?scope=agents&kind=behavior_alert")) == 2
            assert "a" * 32 not in json.dumps(overview)
            print("Behavioral rules and command change deduplication verified")
            break
        time.sleep(1)
    else:
        raise RuntimeError("Behavior monitoring timed out")

    canary = {
        "kind": "investigation",
        "platform": "Windows",
        "host": "local-host",
        "investigation": {
            "state": "armed",
            "checked": now,
            "policy": "existing",
            "dropped": 0,
            "events": [{"app": "cmd.exe", "record": 134, "at": now, "target": "keys"}],
        },
    }
    for _ in range(2):
        load(
            "/api/ingest",
            data=json.dumps(canary).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + os.environ["AGENT_TOKEN"],
            },
        )
    for _ in range(25):
        view = load("/api/overview?scope=agents")
        cases = {r["kind"]: r["id"] for r in view["incidents"]}
        if "decoy_read" in cases and "security_cluster" in cases:
            assert len(load("/api/logs?scope=agents&kind=decoy")) == 1
            evidence = load("/api/investigations/" + str(cases["decoy_read"]))
            assert any(r["link"] == "audit" for r in evidence["timeline"])
            assert any(r["kind"] == "win_defender" for r in evidence["timeline"])
            print("Decoy alert, case evidence and cross-source correlation verified")
            break
        time.sleep(1)
    else:
        raise RuntimeError("Investigation timed out")

    headers = {
        "Authorization": "Bearer " + os.environ["AGENT_TOKEN"],
        "X-Sentinel": "dashboard",
        "Content-Type": "application/json",
    }
    status = load("/api/notifications")
    assert status["dashboard_connections"] == 0
    assert status["desktop"]["pending"] > 0 and not status["telegram"]["enabled"]
    job = load("/api/delivery/desktop/next", data=b"{}", headers=headers)["job"]
    assert job["body"] == "Decoy file read" and job["title"] == f"High | #{cases['decoy_read']}"
    assert "cmd.exe" not in json.dumps(job)
    receipt = {"id": job["id"], "lease": job["lease"], "outcome": "history"}
    assert load("/api/delivery/desktop/ack", data=json.dumps(receipt).encode(), headers=headers)["ok"]
    assert load("/api/notifications")["desktop"]["pending"] == status["desktop"]["pending"] - 1
    print("Transactional notification delivery without a browser verified")


if __name__ == "__main__":
    check()
