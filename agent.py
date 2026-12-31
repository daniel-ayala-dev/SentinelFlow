"""Opt-in host telemetry for a private SentinelFlow lab."""

import argparse
import ipaddress
import json
import os
import platform
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import psutil


def network_bytes():
    stats = psutil.net_io_counters()
    return stats.bytes_sent + stats.bytes_recv if stats else 0


def sample(previous, seconds):
    current = network_bytes()
    memory = psutil.virtual_memory()
    metrics = {
        "cpu": psutil.cpu_percent(),
        "memory": memory.percent,
        "disk": psutil.disk_usage(Path.home().anchor).percent,
        "network": round(max(0, current - previous) * 8 / 1e6 / max(0.01, seconds), 3),
    }
    return current, metrics, memory


def parse_event(line):
    """Normalize a short JSON record or Wazuh JSON alert without forwarding raw text."""
    try:
        row = json.loads(line)
        if not isinstance(row, dict):
            return None
        kind = row.get("kind")
        data = row.get("data") or {}
        win = data.get("win", {})
        groups = row.get("rule", {}).get("groups", [])
        if "authentication_failed" in groups or str(win.get("system", {}).get("eventID")) == "4625":
            kind = "auth_failure"
        if kind == "auth_failure":
            source = row.get("source") or data.get("srcip") or win.get("eventdata", {}).get("ipAddress")
            if not source:
                return {"kind": "security", "message": "Sign-in failure without a source IP"}
            return {
                "kind": kind,
                "source": str(ipaddress.ip_address(source)),
                "message": "Authentication failed",
            }
        if kind in ("service_error", "db_error", "security", "info", "up"):
            return {"kind": kind, "message": str(row.get("message", kind))[:300]}
        if "rule" in row:
            return {"kind": "security", "message": "Wazuh alert received"}
    except (ValueError, TypeError, AttributeError):
        return None


def read_new_lines(path, cursor):
    stat = path.stat()
    offset = cursor[1] if cursor and stat.st_ino == cursor[0] and stat.st_size >= cursor[1] else 0
    rows = []
    with path.open("rb") as handle:
        handle.seek(offset)
        for _ in range(100):
            line = handle.readline()
            if not line.endswith(b"\n"):
                break
            offset = handle.tell()
            if len(line) <= 65536:
                event = parse_event(line)
                if event:
                    rows.append(event)
    return (stat.st_ino, offset), rows


def docker_target(path):
    from dotenv import dotenv_values

    settings = dotenv_values(path, interpolate=False)
    port = settings.get("SENTINEL_PORT") or "8000"
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid SENTINEL_PORT in .env")
    return f"http://127.0.0.1:{port}", settings.get("AGENT_TOKEN")


def main(argv=None, stop_requested=None, memory_reader=None, windows_feed=None):
    parser = argparse.ArgumentParser(description=__doc__)
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--url", default="http://127.0.0.1:8000")
    destination.add_argument(
        "--docker-local", action="store_true", help="Read the local Compose port and token from .env"
    )
    parser.add_argument("--host", default=socket.gethostname())
    parser.add_argument("--depends-on", action="append", default=[])
    parser.add_argument("--log", type=Path, help="Follow new JSON lines from a trusted lab log")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    token = os.getenv("AGENT_TOKEN")
    if args.docker_local:
        try:
            args.url, token = docker_target(Path(__file__).resolve().with_name(".env"))
        except ValueError as exc:
            parser.error(str(exc))
    if not token:
        parser.error("Set AGENT_TOKEN on both the API and the agent first.")
    if (memory_reader or windows_feed) and not args.docker_local:
        parser.error("Windows diagnostics require the local Docker lab.")
    target = urlsplit(args.url)
    if target.scheme != "https" and not (
        target.scheme == "http" and target.hostname in ("127.0.0.1", "localhost")
    ):
        parser.error("Use HTTPS for remote agents.")
    base = {"host": args.host, "platform": platform.system(), "dependencies": args.depends_on}
    cursor = None
    if args.log:
        stat = args.log.stat()
        cursor = (stat.st_ino, stat.st_size)
    previous = network_bytes()
    psutil.cpu_percent()
    last = time.monotonic()
    time.sleep(1)
    with httpx.Client(headers={"Authorization": "Bearer " + token}, timeout=5, trust_env=False) as client:
        while stop_requested is None or not stop_requested():
            now = time.monotonic()
            previous, metrics, memory = sample(previous, now - last)
            last = now
            report = {"kind": "metrics", "sample": metrics}
            if windows_feed and (batches := windows_feed.pending()):
                report["windows"] = batches
            if windows_feed and windows_feed.behavior:
                report["behavior"] = windows_feed.behavior.pending()
            if memory_reader:
                try:
                    profile = memory_reader(memory)
                    if profile["apps"]:
                        report["memory_profile"] = profile
                except (OSError, ValueError, AttributeError) as exc:
                    print("Process counters unavailable:", type(exc).__name__, file=sys.stderr)
            try:

                def send(payload):
                    response = client.post(args.url.rstrip("/") + "/api/ingest", json={**base, **payload})
                    response.raise_for_status()

                while True:
                    try:
                        send(report)
                        break
                    except httpx.HTTPStatusError as exc:
                        if exc.response.status_code != 422:
                            raise
                        if "behavior" in report:
                            del report["behavior"]
                        elif "windows" in report or "memory_profile" in report:
                            report = {"kind": "metrics", "sample": metrics}
                        else:
                            raise
                        print("Server declined diagnostics. Retrying core monitoring.", file=sys.stderr)
                if "windows" in report:
                    windows_feed.acknowledge(report["windows"])
                if "behavior" in report:
                    windows_feed.behavior.acknowledge(report["behavior"])
                if args.log:
                    next_cursor, events = read_new_lines(args.log, cursor)
                    for event in events:
                        send(event)
                    cursor = next_cursor
                print("Reported sample for", args.host, flush=True)
            except (httpx.HTTPError, OSError) as error:
                print("Delivery failed:", type(error).__name__, file=sys.stderr)
                if args.once:
                    return 1
            if args.once:
                return 0
            delay = max(1, 10 - (time.monotonic() - now))
            if stop_requested is None:
                time.sleep(delay)
            else:
                until = time.monotonic() + delay
                while (remaining := until - time.monotonic()) > 0:
                    if stop_requested():
                        return 0
                    time.sleep(min(remaining, 1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
