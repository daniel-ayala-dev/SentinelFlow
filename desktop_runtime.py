"""Private stdin/stdout controller for the installed SentinelFlow window.

No listener or commands from web content. The native menu writes one of three
fixed words. The agent and notifier keep their existing Windows process locks.
"""

import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx

from agent import docker_target

ROOT = Path(__file__).resolve().parent
PYTHON = ROOT / ".venv/Scripts/python.exe"
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
SERVICES = {"api", "postgres", "queue", "prometheus", "grafana"}


def locked(name):
    import msvcrt

    with (ROOT / name).open("a+b") as file:
        file.seek(0)
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno != 13:
                raise
            return True
        msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
        return False


def docker_cli():
    for path in (
        Path(os.environ["LOCALAPPDATA"]) / "Programs/DockerDesktop/resources/bin/docker.exe",
        Path(os.environ["ProgramFiles"]) / "Docker/Docker/resources/bin/docker.exe",
    ):
        if path.is_file():
            return path
    raise FileNotFoundError("Docker Desktop")


def ensure_services(port):
    exe = docker_cli()
    env = dict(os.environ, PATH=str(exe.parent) + os.pathsep + os.environ["PATH"])

    def docker(*args, timeout=15, check=True):
        return subprocess.run(
            [str(exe), "--context", "desktop-linux", *args],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=check,
            creationflags=HIDDEN,
        )

    try:
        ready = docker("info", "--format", "{{.ServerVersion}}", check=False).returncode == 0
    except subprocess.TimeoutExpired:
        ready = False
    if not ready:
        docker("desktop", "start", "--timeout", "180", timeout=210)
    compose = ("compose", "--profile", "monitoring")
    rows = docker(*compose, "ps", "--format", "json").stdout.splitlines()
    healthy = {row["Service"] for row in map(json.loads, rows) if row["Health"] == "healthy"}
    if not SERVICES.issubset(healthy):
        # Keep the existing stack, credentials and volumes. Do not rebuild on sign-in.
        docker(
            *compose,
            "up",
            "-d",
            "--no-build",
            "--no-recreate",
            "--wait",
            "--wait-timeout",
            "180",
            timeout=210,
        )
    if docker(*compose, "port", "api", "8000").stdout.strip() != f"127.0.0.1:{port}".encode():
        raise RuntimeError("Unexpected Compose binding")


def background(script, *args):
    return subprocess.Popen(
        [str(PYTHON), "-X", "utf8", str(ROOT / script), *args],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=HIDDEN,
    )


def start(port):
    ensure_services(port)
    if not locked(".notifier.lock"):
        background("windows_notifications.py")
    if not locked(".local-agent.lock"):
        # The existing reader requests UAC once. No elevation for the desktop or agent.
        background("windows_agent.py", "--investigate")
    return wait_for_agent(True)


def stop():
    # The existing project-specific stop signal is handled by the running agent.
    # Never terminate processes by name, or stop Docker or the delivery worker.
    if locked(".local-agent.lock"):
        (ROOT / ".local-agent.stop").touch()
    return wait_for_agent(False)


def wait_for_agent(target):
    for _ in range(60):
        if locked(".local-agent.lock") == target:
            return True
        time.sleep(0.25)
    return False


def summarize(overview, channels, running):
    if not running:
        return "stopped"
    host = next((h for h in overview["hosts"] if h["name"] == "local-host"), {})
    if not host.get("online") or overview["now"] - host.get("seen", 0) > 60:
        return "waiting"
    # A previously opened incident can outlive a logon session. Do not let it
    # hide loss of audit coverage or an offline notification worker at logon.
    logs = host.get("windows") or {}
    if (
        logs.get("security", {}).get("state") != "connected"
        or (host.get("behavior") or {}).get("state") != "connected"
        or (host.get("investigation") or {}).get("state") != "armed"
    ):
        return "limited"
    if any(channels[c]["enabled"] and not channels[c]["online"] for c in ("desktop", "telegram")):
        return "delivery"
    if any(
        i["severity"] in ("High", "Critical") and i["status"] != "Resolved" for i in overview["incidents"]
    ):
        return "alert"
    return "active"


def status(client, port):
    running = locked(".local-agent.lock")
    try:
        overview = client.get("/api/overview?scope=agents&hours=1").raise_for_status().json()
        channels = client.get("/api/notifications").raise_for_status().json()
        code = summarize(overview, channels, running)
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        code, port = "offline", None
    return {"code": code, "port": port, "running": running}


def output(report):
    print(json.dumps(report, separators=(",", ":")), flush=True)


def watch():
    base, token = docker_target(ROOT / ".env")
    if not token:
        return 1
    port = int(base.rsplit(":", 1)[1])
    commands = queue.Queue(maxsize=16)

    def listen():
        try:
            for line in sys.stdin:
                if line.strip() in {"start", "stop", "refresh"}:
                    commands.put(line.strip())
        finally:
            commands.put("exit")

    threading.Thread(target=listen, daemon=True).start()
    with httpx.Client(base_url=base, trust_env=False, follow_redirects=False, timeout=5) as client:
        while True:
            try:
                action = commands.get(timeout=12)
            except queue.Empty:
                action = "refresh"
            if action == "exit":
                return 0
            if action in ("start", "stop"):
                running = locked(".local-agent.lock")
                output(
                    {
                        "code": "starting" if action == "start" else "stopping",
                        "port": None,
                        "running": running,
                    }
                )
                try:
                    done = start(port) if action == "start" else stop()
                except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError):
                    done = False
                if not done:
                    output({"code": "failed", "port": None, "running": locked(".local-agent.lock")})
                    continue
            output(status(client, port))


if __name__ == "__main__":
    sys.exit(watch())
