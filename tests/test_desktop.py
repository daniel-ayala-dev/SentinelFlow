"""Controller tests use a temporary signal directory and never stop the live agent."""

import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

import desktop_runtime as runtime


def feed():
    return {
        "now": 300,
        "hosts": [
            {
                "name": "local-host",
                "seen": 293,
                "online": True,
                "windows": {"security": {"state": "connected"}},
                "behavior": {"state": "connected"},
                "investigation": {"state": "armed"},
            }
        ],
        "incidents": [],
    }, {key: {"enabled": True, "online": True} for key in ("desktop", "telegram")}


def test_desktop_never_reports_stopped_stale_or_limited_as_healthy():
    data, channels = feed()
    assert runtime.summarize(data, channels, True) == "active"
    assert runtime.summarize(data, channels, False) == "stopped"
    host = data["hosts"][0]
    host["seen"] = 210
    assert runtime.summarize(data, channels, True) == "waiting"
    host["seen"] = 299
    host["windows"]["security"]["state"] = "denied"
    assert runtime.summarize(data, channels, True) == "limited"
    host["windows"]["security"]["state"] = "connected"
    host["investigation"]["state"] = "stale"
    assert runtime.summarize(data, channels, True) == "limited"
    host["investigation"]["state"] = "armed"
    channels["telegram"]["online"] = False
    assert runtime.summarize(data, channels, True) == "delivery"
    channels["telegram"]["enabled"] = False
    assert runtime.summarize(data, channels, True) == "active"
    data["incidents"] = [{"severity": "High", "status": "Open"}]
    assert runtime.summarize(data, channels, True) == "alert"
    host["windows"]["security"]["state"] = "denied"
    assert runtime.summarize(data, channels, True) == "limited"
    host["windows"]["security"]["state"] = "connected"
    channels["telegram"]["enabled"] = True
    assert runtime.summarize(data, channels, True) == "delivery"
    channels["telegram"]["online"] = True
    data["incidents"][0]["status"] = "Resolved"
    assert runtime.summarize(data, channels, True) == "active"


def test_data_returned_to_desktop_has_no_private_fields(monkeypatch):
    data, delivery = feed()
    data["hosts"][0]["investigation"]["private"] = "fixture"
    monkeypatch.setattr(runtime, "locked", lambda _: True)

    def reply(req):
        assert req.url.host == "127.0.0.1" and "authorization" not in req.headers
        return httpx.Response(200, json=delivery if req.url.path.endswith("notifications") else data)

    with httpx.Client(base_url="http://127.0.0.1", transport=httpx.MockTransport(reply)) as client:
        assert runtime.status(client, 8000) == {"code": "active", "port": 8000, "running": True}
    with httpx.Client(
        base_url="http://127.0.0.1", transport=httpx.MockTransport(lambda req: httpx.Response(503))
    ) as client:
        assert runtime.status(client, 8000) == {"code": "offline", "port": None, "running": True}


def test_signin_only_starts_missing_services(monkeypatch):
    calls = []
    monkeypatch.setattr(runtime, "docker_cli", lambda: Path("docker"))
    monkeypatch.setattr(runtime, "ensure_services", lambda port: calls.append(port))
    monkeypatch.setattr(runtime, "locked", lambda name: True)
    monkeypatch.setattr(runtime, "background", lambda *args: calls.append(args))
    assert runtime.start(8000)
    assert calls == [8000]
    calls.clear()
    monkeypatch.setattr(runtime, "locked", lambda name: False)
    monkeypatch.setattr(runtime, "wait_for_agent", lambda target: target)
    assert runtime.start(8000)
    assert calls == [8000, ("windows_notifications.py",), ("windows_agent.py", "--investigate")]


@pytest.mark.parametrize("cold", [True, False])
def test_docker_signin_order_and_loopback_only(monkeypatch, cold):
    seen = []
    binding = b"127.0.0.1:8123"

    def run(args, **kwargs):
        assert args[1:3] == ["--context", "desktop-linux"]
        seen.append(args[3:])
        out = b""
        if "ps" in args and not cold:
            out = b"\n".join(
                json.dumps({"Service": s, "Health": "healthy"}).encode() for s in runtime.SERVICES
            )
        if "port" in args:
            out = binding
        return subprocess.CompletedProcess(args, int(cold and "info" in args), stdout=out)

    monkeypatch.setattr(runtime, "docker_cli", lambda: Path("docker"))
    monkeypatch.setattr(subprocess, "run", run)
    runtime.ensure_services(8123)
    assert any(a[:2] == ["desktop", "start"] for a in seen) is cold
    assert any("up" in a and "--no-recreate" in a and "--no-build" in a for a in seen) is cold
    binding = b"0.0.0.0:8123"
    with pytest.raises(RuntimeError):
        runtime.ensure_services(8123)


@pytest.mark.skipif(os.name != "nt", reason="Windows file locks")
def test_stop_real_windows_lock_in_disposable_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime, "ROOT", tmp_path)
    assert runtime.stop()
    assert not (tmp_path / ".local-agent.stop").exists()
    code = """import msvcrt,time,pathlib
with open('.local-agent.lock','a+b') as lock:
    msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
    end=time.monotonic()+10
    while not pathlib.Path('.local-agent.stop').exists():
        if time.monotonic()>end: raise TimeoutError()
        time.sleep(.1)
"""
    with subprocess.Popen([sys.executable, "-c", code], cwd=tmp_path) as process:
        assert runtime.wait_for_agent(True)
        assert runtime.stop()
        assert process.wait(timeout=3) == 0
    assert not (tmp_path / ".notifier.stop").exists()
    assert (tmp_path / ".local-agent.stop").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows process and file locking")
def test_controller_starts_and_stops_agent_without_touching_host(tmp_path, monkeypatch):
    # Use the actual agent lock, stop handler and background launcher with
    # monitoring replaced by a bounded idle loop. No logs, UAC or network.
    root = str(runtime.ROOT)
    (tmp_path / "windows_agent.py").write_text(
        f"""import sys, time
from pathlib import Path
sys.path.insert(0, {root!r})
import windows_agent as local
local.ROOT = Path.cwd()
assert sys.argv[1:] == ["--investigate"]
def idle(args, stop_requested, **kwargs):
    deadline = time.monotonic() + 12
    while not stop_requested():
        if time.monotonic() >= deadline:
            return 1
        time.sleep(.05)
    return 0
local.agent.main = idle
sys.exit(local.run(metrics_only=True))
""",
        encoding="utf-8",
    )
    real_lock = runtime.locked
    monkeypatch.setattr(runtime, "ROOT", tmp_path)
    monkeypatch.setattr(runtime, "PYTHON", Path(sys.executable))
    monkeypatch.setattr(runtime, "locked", lambda name: name == ".notifier.lock" or real_lock(name))
    monkeypatch.setattr(runtime, "ensure_services", lambda port: None)
    processes = []
    launch = runtime.background

    def track(*args):
        processes.append(launch(*args))

    monkeypatch.setattr(runtime, "background", track)
    assert runtime.start(8000)
    assert runtime.start(8000)
    assert len(processes) == 1
    assert runtime.stop()
    assert processes[0].wait(timeout=5) == 0
    assert not (tmp_path / ".local-agent.stop").exists()
