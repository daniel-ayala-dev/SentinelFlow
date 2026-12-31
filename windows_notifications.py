"""User-session delivery agent. No browser, administrator access or listening ports."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx

import agent
import telegram_local

ROOT = Path(__file__).resolve().parent
STOP = ROOT / ".notifier.stop"


def toast(job):
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    payload = {"tag": f"sf{job['id']}", "title": job["title"], "body": job["body"]}
    result = subprocess.run(
        [str(exe), "-NoProfile", "-NonInteractive", "-File", str(ROOT / "desktop_toast.ps1")],
        input=(json.dumps(payload) + "\n").encode("ascii"),
        capture_output=True,
        timeout=15,
        creationflags=subprocess.CREATE_NO_WINDOW,
        check=False,
    )
    status = result.stdout.strip().decode("ascii", "ignore")
    return status if status in {"history", "submitted", "disabled"} else "retry"


def pairing():
    if not telegram_local.PAIR.exists():
        return None
    return hashlib.sha256(telegram_local.PAIR.read_bytes()).hexdigest()[:16]


def telegram(job, pair):
    if not pair or pair != pairing():
        return "failed"
    token, chat = telegram_local.credentials()
    if pair != pairing():
        return "failed"
    with httpx.Client(timeout=8, trust_env=False) as client:
        telegram_local.send(client, token, chat, "SentinelFlow | " + job["title"] + "\n" + job["body"])
    return "accepted"


def dispatch(channel, job, pair):
    try:
        if channel == "desktop":
            return toast(job)
        return telegram(job, pair)
    except (
        telegram_local.BotError,
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        subprocess.SubprocessError,
    ):
        return "retry"


def pump(base, token, channel, stop):
    headers = {"Authorization": "Bearer " + token, "X-Sentinel": "dashboard"}
    with httpx.Client(headers=headers, trust_env=False, timeout=5, follow_redirects=False) as local:
        url = base + "/api/delivery/" + channel
        pending = None
        while not stop.is_set():
            try:
                if pending is None:
                    pair = pairing() if channel == "telegram" else None
                    response = local.post(url + "/next", json={"pair": pair})
                    response.raise_for_status()
                    job = response.json()["job"]
                    if not job:
                        stop.wait(1.25)
                        continue
                    outcome = dispatch(channel, job, pair)
                    pending = {"id": job["id"], "lease": job["lease"], "outcome": outcome}
                # Retry the acknowledgement first after a transient server interruption.
                response = local.post(url + "/ack", json=pending)
                if response.status_code != 409:
                    response.raise_for_status()
                pending = None
                stop.wait(0.5 if channel == "desktop" else 1.1)
            except (OSError, ValueError, KeyError, TypeError, httpx.HTTPError):
                stop.wait(3)


def main():
    import msvcrt

    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stop", action="store_true")
    mode.add_argument("--background", action="store_true")
    args = parser.parse_args()
    if args.background:
        subprocess.Popen(
            [sys.executable, "-X", "utf8", str(Path(__file__).resolve())],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return 0
    with (ROOT / ".notifier.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno != 13:
                raise
            if args.stop:
                STOP.touch()
            return 0
        if args.stop:
            return 0
        STOP.unlink(missing_ok=True)
        base, token = agent.docker_target(ROOT / ".env")
        if not token:
            return 1
        stop = threading.Event()
        workers = [
            threading.Thread(target=pump, args=(base, token, channel, stop), daemon=True)
            for channel in ("desktop", "telegram")
        ]
        for thread in workers:
            thread.start()
        try:
            while not STOP.exists() and all(thread.is_alive() for thread in workers):
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            for thread in workers:
                thread.join(timeout=18)
            STOP.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
