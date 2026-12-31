"""Read a bounded, metadata-only stream from the local Windows collector."""

import json
import os
import subprocess
import threading
from collections import defaultdict, deque
from pathlib import Path

from behavior_sensor import BehaviorSensor
from windows_investigation import Inspector


class WindowsFeed:
    def __init__(self, security=False, behavior=False, *, target=None, setup=False):
        self.security = security
        self.behavior = BehaviorSensor() if behavior else None
        self.inspector = Inspector() if target else None
        self.target, self.setup = target, setup
        self.lock = threading.Lock()
        self.queue = defaultdict(deque)
        self.status = {}
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.read, daemon=True)
        self.process = None

    def receive(self, packet):
        channel = packet["channel"]
        if self.inspector and channel == "canary":
            self.inspector.capture(packet)
            return
        if self.behavior and channel in ("plans", "starts"):
            self.behavior.accept(packet)
            return
        if channel not in ("security", "system", "defender", "tasks"):
            return
        with self.lock:
            pending = self.queue[channel]
            for row in packet.pop("events"):
                if len(pending) >= 1024:
                    packet["state"] = "partial"
                    break
                pending.append(row)
            self.status[channel] = packet

    def pending(self):
        with self.lock:
            return [{**state, "events": list(self.queue[key])[:64]} for key, state in self.status.items()]

    def acknowledge(self, sent):
        with self.lock:
            for batch in sent:
                for _ in batch["events"]:
                    self.queue[batch["channel"]].popleft()

    def read(self):
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        script = Path(__file__).with_name("windows_events.ps1").resolve()
        args = [
            str(powershell),
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(script),
            "-AgentPid",
            str(os.getpid()),
        ]
        if self.behavior:
            args.append("-Behavior")
            self.behavior.seed()
        if self.inspector:
            args.append("-Investigate")
            if self.setup:
                args.append("-SetupCanary")
        request = self.security
        if self.behavior and not request:
            self.behavior.last_trace = float("-inf")
        while not self.stop.is_set():
            try:
                command = [*args, "-RequestSecurity"] if request else args
                request = False  # Never repeat a UAC prompt after an error or cancellation.
                with subprocess.Popen(
                    command,
                    cwd=script.parent,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                ) as process:
                    self.process = process
                    for line in process.stdout:
                        if self.stop.is_set():
                            process.terminate()
                            break
                        try:
                            self.receive(json.loads(line))
                        except (ValueError, TypeError, KeyError, AttributeError):
                            continue
            except OSError:
                pass
            if not self.stop.is_set():
                with self.lock:
                    for name in ("system", "security", "defender", "tasks"):
                        self.status[name] = {"channel": name, "state": "error", "checked": 0}
                self.stop.wait(15)

    def __enter__(self):
        self.worker.start()
        if self.behavior:
            threading.Thread(target=self.behavior.sample_if_needed, args=(self.stop,), daemon=True).start()
        if self.inspector:
            threading.Thread(target=self.inspector.run, args=(self.stop, *self.target), daemon=True).start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        if self.process and self.process.poll() is None:
            self.process.terminate()
        self.worker.join(timeout=2)
