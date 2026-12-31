"""Local attribution of Windows RAM pressure. All actions are analyst suggestions."""

import platform
from itertools import pairwise
from pathlib import Path

from .detection import Baseline


def wsl_memory():
    # The local Linux API container shares the WSL VM's /proc view. No Docker socket.
    if "microsoft" not in platform.release().lower() or "wsl2" not in platform.release().lower():
        return None
    try:
        fields = {}
        for row in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            key, value = row.split(":", 1)
            if key in ("MemTotal", "MemAvailable", "Cached", "Shmem", "Inactive(file)"):
                fields[key] = int(value.split()[0])
        return {
            "total_mib": round(fields["MemTotal"] / 1024),
            "available_mib": round(fields["MemAvailable"] / 1024),
            "cache_mib": round(max(0, fields["Cached"] - fields["Shmem"]) / 1024),
            "inactive_mib": round(fields["Inactive(file)"] / 1024),
        }
    except (OSError, KeyError, ValueError, IndexError):
        return None


def size(mib):
    return f"{mib / 1024:.2f} GiB" if mib >= 1024 else f"{mib} MiB"


def guidance(mib, total, name, vm):
    key = name.casefold()
    if mib < total * 0.10:
        return (
            "Distributed usage",
            "No single group accounts for 10% of physical RAM.",
            [
                "Compare the largest groups with Task Manager after saving your work.",
                "Check Resource Monitor for hardware reservations and Task Manager for growing kernel pools.",
            ],
        )
    share = f"{name} holds {size(mib)} ({100 * mib / total:.1f}% of physical RAM)."
    if key == "vmmemwsl":
        if (
            vm
            and vm["cache_mib"] >= mib * 0.5
            and vm["inactive_mib"] >= mib * 0.25
            and vm["available_mib"] >= vm["total_mib"] * 0.5
        ):
            return (
                "WSL file cache likely contributes",
                (
                    f"{share} About {size(vm['cache_mib'])} is file cache inside WSL. "
                    "Linux can reuse much of it. Windows may still have little headroom."
                ),
                [
                    "Let builds finish, then compare WSL memory and available Windows RAM after a few idle minutes.",
                    "If pressure persists, check WSL autoMemoryReclaim and review a memory limit that leaves room for builds. Restarting WSL interrupts Docker and monitoring.",
                ],
            )
        return (
            "WSL is the largest consumer",
            share,
            [
                "Compare Docker Desktop container memory with running WSL distributions.",
                "Review active workloads and memory limits before pausing any unused jobs.",
            ],
        )
    if key in {"chrome", "msedge", "firefox", "brave", "opera"}:
        return (
            "Browser memory",
            share,
            [
                "Use the browser task manager to identify heavy tabs and extensions.",
                "Save work, close unused tabs, then compare available RAM. Consider sleeping inactive tabs.",
            ],
        )
    if key in {"svchost", "msmpeng", "system", "memory compression", "secure system", "lsass"}:
        return (
            "Windows services",
            share,
            [
                "Check service activity, updates and scheduled scans in Task Manager.",
                "Leave system and security processes running. Compare again after background jobs finish.",
            ],
        )
    return (
        "Largest application group",
        share,
        [
            "Check which tasks and windows in this group are active in Task Manager.",
            "Save work and close unused windows. Compare RAM at the same workload before considering an app update.",
        ],
    )


def diagnose(history, profile, percent, ts, *, investigating=False):
    """Keep a short, contiguous series. A large group alone cannot establish a leak."""
    if history and (ts - history[-1]["ts"] > 25 or history[-1]["total_mib"] != profile.total_mib):
        history.clear()
    current = {**profile.model_dump(), "ts": ts, "percent": percent}
    current["apps"].sort(key=lambda app: -app["mib"])
    history.append(current)
    top = current["apps"][0]
    vm = wsl_memory() if top["name"].casefold() == "vmmemwsl" else None
    high = percent >= Baseline.limit
    if high or ((investigating or percent >= 85) and top["mib"] >= profile.total_mib * 0.2):
        title, summary, steps = guidance(top["mib"], profile.total_mib, top["name"], vm)
    else:
        title, summary, steps = (
            "Below the memory threshold",
            f"{top['name']} is the largest group at {size(top['mib'])}. No action needed.",
            [],
        )
    trend = None
    if len(history) >= 3 and ts - history[0]["ts"] >= 15:
        values = [
            next((a["mib"] for a in reading["apps"] if a["name"] == top["name"]), None) for reading in history
        ]
        if None not in values:
            delta = values[-1] - values[0]
            trend = {"seconds": round(ts - history[0]["ts"]), "delta_mib": delta}
            if (
                high
                and len(values) >= 5
                and delta >= max(256, values[0] * 0.2)
                and all(b >= a for a, b in pairwise(values))
            ):
                steps.append("This group is growing. Recheck under steady load before investigating a leak.")
    consecutive = 0
    for row in reversed(history):
        if row["percent"] < Baseline.limit:
            break
        consecutive += 1
    return {
        **current,
        "high": high,
        "consecutive": consecutive,
        "title": title,
        "summary": summary,
        "steps": steps,
        "wsl": vm,
        "trend": trend,
    }
