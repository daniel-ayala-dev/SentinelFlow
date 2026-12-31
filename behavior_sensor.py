"""Resolve process ancestry locally. No process arguments or raw PIDs leave this module."""

import hashlib
import re
import threading
import time
from collections import deque
from datetime import datetime
from itertools import islice

import psutil


def safe_name(value):
    if not value or not re.fullmatch(r"[a-zA-Z0-9_().+ -]{1,72}", value):
        return "other"
    return value.lower()


class BehaviorSensor:
    def __init__(self):
        self.lock = threading.Lock()
        self.parents = {}
        self.starts = deque()
        self.plans = None
        self.checked = 0
        self.state = "waiting"
        self.dropped = 0
        self.last_trace = time.monotonic()
        self.sampled = {}

    def seed(self):
        for process in psutil.process_iter(["pid", "name", "create_time"]):
            row = process.info
            if row["create_time"] and row["name"]:
                self.parents[row["pid"]] = (int(row["create_time"] * 1000), safe_name(row["name"]))

    def sample_if_needed(self, stop):
        """If Windows cannot deliver WMI starts, sample visible PIDs and label the lower coverage."""
        previous = set(psutil.pids())
        while not stop.wait(1):
            current = set(psutil.pids())
            if time.monotonic() - self.last_trace >= 25:
                events = []
                for pid in current - previous:
                    try:
                        p = psutil.Process(pid)
                        events.append(
                            {
                                "at": int(p.create_time() * 1000),
                                "pid": pid,
                                "parent": p.ppid(),
                                "app": p.name(),
                            }
                        )
                    except (psutil.Error, OSError):
                        continue
                self.accept(
                    {
                        "channel": "starts",
                        "state": "sampled",
                        "checked": int(time.time() * 1000),
                        "events": events,
                    }
                )
            previous = current

    def accept(self, packet):
        with self.lock:
            if packet["channel"] == "plans":
                self.plans = {k: packet[k] for k in ("items", "checked", "state")}
                return
            if packet["state"] == "connected":
                self.last_trace = time.monotonic()
            elif (packet["state"] == "sampled" and time.monotonic() - self.last_trace < 25) or (
                packet["state"] == "error" and self.state == "sampled"
            ):
                return
            self.checked = packet["checked"]
            self.state = packet["state"]
            self.dropped += packet.get("dropped", 0)
            for row in sorted(packet["events"], key=lambda r: r["at"]):
                pid, at = row["pid"], row["at"]
                if self.state == "sampled":
                    self.sampled[pid] = at
                elif abs(self.sampled.pop(pid, -10000) - at) < 250:
                    continue
                name = safe_name(row["app"])
                born, parent = self.parents.get(row["parent"], (0, "unknown"))
                if born > at or row["parent"] == pid:
                    parent = "unknown"
                self.parents[pid] = (at, name)
                if len(self.starts) >= 2048:
                    self.dropped += 1
                    continue
                self.starts.append(
                    {
                        "at": at,
                        "app": name,
                        "parent": parent,
                        "hour": datetime.fromtimestamp(at / 1000).hour,
                        "ref": hashlib.sha256(f"{at}-{pid}".encode()).hexdigest()[:16],
                    }
                )
            if len(self.parents) > 4096:
                alive = set(psutil.pids())
                self.parents = {pid: data for pid, data in self.parents.items() if pid in alive}
            self.sampled = {pid: at for pid, at in self.sampled.items() if at > self.checked - 60000}

    def pending(self):
        with self.lock:
            return {
                "checked": self.checked,
                "state": self.state,
                "dropped": self.dropped,
                "starts": list(islice(self.starts, 256)),
                "plans": self.plans,
            }

    def acknowledge(self, sent):
        with self.lock:
            for _ in sent["starts"]:
                self.starts.popleft()
            if sent["plans"] is self.plans:
                self.plans = None
