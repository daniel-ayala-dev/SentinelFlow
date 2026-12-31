"""Windows-only local inspection. No arguments, raw paths, PIDs or socket addresses in reports."""

import ctypes as ct
import hashlib
import ipaddress
import os
import stat
import sys
import threading
import time
import uuid
from collections import Counter, deque
from functools import lru_cache
from pathlib import Path

import httpx
import psutil

from behavior_sensor import safe_name

ROOT = Path(__file__).resolve().parent
DECOYS = {
    "api-keys.txt": "LAB ONLY - inert data\nservice=demo.invalid\napi_key=SF_DECOY_NOT_A_KEY_0000\n",
    "passwords.txt": "LAB ONLY - inert data\naccount=sample@example.invalid\npassword=SF_DECOY_NOT_A_PASSWORD\n",
}


def prepare_decoys(root=ROOT):
    # Create exclusively as the ordinary user, never replace existing material.
    folder = root / "Access Keys"
    folder.mkdir()
    for name, body in DECOYS.items():
        with (folder / name).open("x", encoding="ascii") as f:
            f.write(body)


class TrustFile(ct.Structure):
    _fields_ = [
        ("size", ct.c_uint32),
        ("path", ct.c_wchar_p),
        ("handle", ct.c_void_p),
        ("subject", ct.c_void_p),
    ]


class TrustData(ct.Structure):
    _fields_ = [
        ("size", ct.c_uint32),
        ("policy", ct.c_void_p),
        ("sip", ct.c_void_p),
        ("ui", ct.c_uint32),
        ("revocation", ct.c_uint32),
        ("choice", ct.c_uint32),
        ("file", ct.POINTER(TrustFile)),
        ("action", ct.c_uint32),
        ("state", ct.c_void_p),
        ("url", ct.c_wchar_p),
        ("flags", ct.c_uint32),
        ("context", ct.c_uint32),
        ("settings", ct.c_void_p),
    ]


def signature(path):
    """Verify embedded Authenticode using local trust data, no UI or network fetch."""
    verify = ct.WinDLL("wintrust", winmode=0x800).WinVerifyTrust
    verify.argtypes = (ct.c_void_p, ct.c_void_p, ct.POINTER(TrustData))
    verify.restype = ct.c_uint32
    action = ct.create_string_buffer(uuid.UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
    file = TrustFile(ct.sizeof(TrustFile), str(path))
    data = TrustData(size=ct.sizeof(TrustData), ui=2, choice=1, file=ct.pointer(file), flags=0x1010)
    result = verify(-1, action, ct.byref(data))
    return {0: "valid", 0x800B0100: "no_embedded", 0x80096010: "mismatch"}.get(result, "unverified")


def location(path):
    path = os.path.normcase(path)
    for directory, group in (
        (os.getenv("TEMP"), "temp"),
        (Path.home() / "Downloads", "downloads"),
        (os.getenv("SystemRoot"), "windows"),
        (os.getenv("ProgramFiles"), "installed"),
        (os.getenv("ProgramFiles(x86)"), "installed"),
        (Path.home(), "profile"),
    ):
        if directory and path.startswith(os.path.normcase(directory).rstrip("\\") + "\\"):
            return group
    return "other"


@lru_cache(maxsize=512)
def inspect_binary(path, size, changed):
    if size > 128 * 1024**2:
        return "skipped", None
    with open(path, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    status = signature(path)
    after = os.stat(path)
    if (after.st_mtime_ns, after.st_size) != (changed, size):
        return "unverified", None
    return status, digest


def local_file(path):
    if not path or not path.lower().endswith(".exe") or not os.path.splitdrive(path)[0].endswith(":"):
        return False
    if ct.windll.kernel32.GetDriveTypeW(str(Path(path).anchor)) != 3:
        return False
    # Avoid junctions, cloud placeholders and symlinks before touching contents.
    for component in [*reversed(Path(path).parents), Path(path)]:
        attrs = os.lstat(component).st_file_attributes
        if attrs & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE | 0x400000):
            return False
    return True


def sockets():
    try:
        return Counter(
            s.pid
            for s in psutil.net_connections("tcp")
            if s.pid
            and s.status == psutil.CONN_ESTABLISHED
            and s.raddr
            and not ipaddress.ip_address(s.raddr.ip.split("%")[0]).is_loopback
        )
    except (ValueError, OSError, psutil.Error):
        return None


def image_details(path):
    try:
        if local_file(path):
            s = os.stat(path)
            return inspect_binary(path, s.st_size, s.st_mtime_ns)
    except (OSError, ValueError):
        pass
    return "unverified", None


class Inspector:
    def __init__(self):
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.queue = deque()
        self.health = {"state": "starting", "checked": 0, "policy": "unknown"}
        self.dropped = 0
        self.cache = {}
        self.snapshot = None
        self.prev_cpu = {}
        self.error_line = 0

    def capture(self, packet):
        with self.lock:
            if packet.get("errorLine") and self.error_line != packet["errorLine"]:
                self.error_line = int(packet["errorLine"])
                print("Decoy reader setup failed at script line", self.error_line, file=sys.stderr)
            self.health = {k: packet[k] for k in ("state", "policy", "checked")}
            for row in packet["events"]:
                if len(self.queue) < 2048:
                    self.queue.append(row)
                else:
                    self.dropped += 1
        self.wake.set()

    def scan(self):
        tcp = sockets()
        now = time.monotonic()
        prev, groups, cache = {}, {}, {}
        logical = psutil.cpu_count() or 1
        for p in psutil.process_iter(["exe", "name", "create_time", "cpu_times", "memory_info"]):
            r = p.info
            path = r["exe"]
            if not path or not r["name"] or not r["create_time"]:
                continue
            name = safe_name(r["name"])
            if path not in groups:
                trust, sha = image_details(path)
                groups[path] = {
                    "app": name,
                    "location": location(path),
                    "signature": trust,
                    "sha256": sha,
                    "count": 0,
                    "tcp": 0 if tcp is not None else None,
                    "ram": 0,
                    "cpu": None,
                }
            g = groups[path]
            g["count"] += 1
            ram = round(r["memory_info"].rss / 1048576) if r["memory_info"] else 0
            g["ram"] += ram
            if tcp is not None:
                g["tcp"] += tcp[p.pid]
            ident = (p.pid, r["create_time"])
            cpu = None
            if times := r["cpu_times"]:
                total = times.user + times.system
                prev[ident] = (now, total)
                if ident in self.prev_cpu:
                    last, elapsed = self.prev_cpu[ident]
                    cpu = round(min(100, max(0, (total - elapsed) * 100 / (now - last) / logical)), 1)
                    g["cpu"] = min(100, round((g["cpu"] or 0) + cpu, 1))
            cache[p.pid] = (
                r["create_time"],
                path,
                dict(g, count=1, ram=ram, cpu=cpu, tcp=tcp[p.pid] if tcp is not None else None),
            )
        self.prev_cpu = prev
        self.cache = cache
        # High-value combinations first if there are more than 256 images.
        ordered = sorted(
            groups.values(),
            key=lambda g: (
                g["signature"] == "mismatch",
                g["location"] in ("temp", "downloads"),
                g["tcp"] or 0,
                g["ram"],
            ),
            reverse=True,
        )
        return {"at": int(time.time() * 1000), "images": ordered[:256], "total": len(ordered)}

    def enrich(self, row):
        pid, at = row["pid"], row["at"] / 1000
        name = safe_name(row["app"])
        event = {k: row[k] for k in ("at", "target", "record")}
        event["app"] = name
        try:
            p = psutil.Process(pid)
            birth = p.create_time()
            if birth > at + 0.001 or safe_name(p.name()) != name or name == "other":
                return event
            parent = p.parent()
            if parent:
                event["parent"] = safe_name(parent.name())
            cached = self.cache.get(pid)
            if cached and cached[0] == birth and cached[2]["app"] == name:
                event["image"] = cached[2]
        except (psutil.Error, OSError):
            pass
        return event

    def run(self, stop, base, token):
        def inventory():
            while not stop.is_set():
                try:
                    result = self.scan()
                    with self.lock:
                        self.snapshot = result
                    self.wake.set()
                except (OSError, ValueError, psutil.Error) as exc:
                    print("Image inspection unavailable", type(exc).__name__, file=sys.stderr)
                stop.wait(15)

        threading.Thread(target=inventory, daemon=True).start()
        with httpx.Client(headers={"Authorization": "Bearer " + token}, timeout=4, trust_env=False) as client:
            while not stop.is_set():
                self.wake.wait(6)
                self.wake.clear()
                if stop.is_set():
                    break
                with self.lock:
                    snapshot = self.snapshot
                    events = list(self.queue)[:64]
                    batch = {**self.health, "dropped": self.dropped, "snapshot": snapshot}
                batch["events"] = [self.enrich(r) for r in events]
                try:
                    res = client.post(
                        base + "/api/ingest",
                        json={
                            "kind": "investigation",
                            "platform": "Windows",
                            "host": "local-host",
                            "investigation": batch,
                        },
                    )
                    res.raise_for_status()
                except httpx.HTTPError as exc:
                    print("Investigation delivery failed", type(exc).__name__, file=sys.stderr)
                    stop.wait(2)
                    self.wake.set()
                    continue
                with self.lock:
                    for _ in events:
                        self.queue.popleft()
                    if self.queue:
                        self.wake.set()
                    if self.snapshot is snapshot:
                        self.snapshot = None
