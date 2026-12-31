"""Deterministic fixtures and synthetic inputs. No probes or system changes."""

import math
import random

from .detection import RULES, descendants
from .models import Event, Host, Incident, Report, Sample

GRAPH = {
    "db-prod-01": [],
    "api-gateway": ["db-prod-01"],
    "auth-service": ["db-prod-01"],
    "billing-api": ["db-prod-01"],
    "orders-api": ["db-prod-01"],
    "web-prod-01": ["api-gateway"],
    "web-prod-02": ["api-gateway"],
    "login-portal": ["auth-service"],
    "checkout": ["orders-api", "billing-api"],
    "worker-01": ["orders-api"],
    "reports-api": ["billing-api"],
    "db-replica-01": [],
    "linux-srv-01": [],
    "win-srv-02": [],
    "backup-01": [],
    "cache-01": [],
    "mail-srv-01": [],
    "proxy-01": [],
    "vpn-gateway": [],
    "dns-01": [],
    "win-srv-01": [],
    "storage-01": [],
    "app-srv-03": [],
    "monitor-01": [],
}
NAMES = list(GRAPH)
SYSTEM = [
    "Health check passed",
    "Metrics batch received",
    "Worker completed scheduled task",
    "Service heartbeat received",
]
SECURITY = ["Session validated", "Access policy matched", "User signed in", "Audit record received"]


def normal(name, rng):
    i = NAMES.index(name)
    return Sample(
        cpu=rng.randint(14, 42) + i % 12,
        memory=rng.randint(31, 58) + i % 15,
        disk=36 + i * 7 % 45,
        network=round(rng.uniform(8, 47) + i, 1),
    )


def simulation(scenario):
    if scenario == "database":
        return [Report(host="db-prod-01", kind="db_error", message="Database connection refused")] + [
            Report(host=h, kind="service_error", message="Upstream connection timed out")
            for h in descendants(GRAPH, "db-prod-01")
        ]
    if scenario == "auth":
        return [
            Report(
                host="linux-srv-01", kind="auth_failure", source="192.0.2.42", message="Authentication failed"
            )
            for _ in range(47)
        ]
    if scenario == "outage":
        return [Report(host="win-srv-02", kind="down", message="No heartbeat from host")]
    if scenario == "service":
        return [Report(host="cache-01", kind="service_error", message="Cache service unavailable")]
    name = {"cpu": "web-prod-01", "memory": "worker-01", "network": "proxy-01", "normal": "dns-01"}[scenario]
    if scenario == "normal":
        return [Report(host=name, kind="metrics", sample=normal(name, random)) for _ in range(12)]
    sample = Sample(cpu=44, memory=54, disk=36 + NAMES.index(name) * 7 % 45, network=31)
    setattr(sample, scenario, {"cpu": 98, "memory": 96, "network": 1920}[scenario])
    return [Report(host=name, kind="metrics", sample=sample)]


def seed(session, now):
    rng = random.Random(73)
    for name, deps in GRAPH.items():
        sample = normal(name, rng)
        if name == "web-prod-02":
            sample.cpu = 97
        session.add(
            Host(
                scope="lab",
                name=name,
                platform="Windows" if name.startswith("win") else "Linux",
                online=name != "backup-01",
                seen=now - (1180 if name == "backup-01" else 0),
                dependencies=deps,
                sample=sample.model_dump(),
            )
        )
        for j in range(48):
            session.add(
                Event(
                    scope="lab",
                    ts=now - (j + 1) * 1800 - rng.randrange(120),
                    host=name,
                    kind="metrics",
                    message="Resource sample collected",
                    sample=normal(name, rng).model_dump(),
                )
            )

    replay(session, now, 0)
    seed_incidents(session, now, rng)


def replay(session, now, after):
    """Fill gaps in the synthetic history only. Keep operator edits and agent data intact."""
    rng = random.Random(973)
    # Compact repeated messages into batches while preserving event counts.
    for i in range(576):
        t = now - (576 - i) * 300 + 145
        if t <= after:
            continue
        x = i / 3
        spikes = sum(75 * math.exp(-(((x - a) / 1.6) ** 2)) for a in (107, 136, 153, 171, 183))
        load = 66 + 18 * math.sin(x * 0.37) + 13 * math.cos(x * 0.16) + 10 * math.sin(x * 1.55) + spikes
        security = 19 + 8 * math.sin(x * 0.54) + 5 * math.cos(x * 0.3) + spikes * 0.45
        for kind, messages, amount in [("info", SYSTEM, load), ("security", SECURITY, security)]:
            session.add(
                Event(
                    scope="lab",
                    ts=t,
                    host=rng.choice(NAMES),
                    kind=kind,
                    message=rng.choice(messages),
                    count=max(3, round(amount * rng.uniform(0.65, 1.35))),
                )
            )


def seed_incidents(session, now, rng):
    example = [
        (
            "database",
            "db-prod-01",
            2,
            "Open",
            "The database refused connections. Ten downstream services reported timeouts in the same interval.",
        ),
        (
            "auth",
            "linux-srv-01",
            8,
            "Investigating",
            "47 failed sign-ins from 192.0.2.18 within five minutes.",
        ),
        ("cpu", "web-prod-02", 14, "Open", "CPU usage reached 97% against a 90% threshold."),
        (
            "network",
            "vpn-gateway",
            26,
            "Investigating",
            "Network traffic reached 840 Mbps against a median of 38 Mbps.",
        ),
        ("disk", "storage-01", 42, "Open", "Disk usage reached 93%."),
        ("outage", "backup-01", 57, "Investigating", "No heartbeat received for more than 60 seconds."),
        ("memory", "app-srv-03", 88, "Open", "Memory utilization reached 96%."),
        ("service", "mail-srv-01", 97, "Investigating", "Service health check failed."),
        ("login", "win-srv-01", 150, "Open", "A sign-in failed during a scheduled audit."),
        ("disk", "win-srv-02", 195, "Open", "Disk usage reached 92%."),
        ("anomaly", "worker-01", 230, "Investigating", "Resource usage differs from its usual profile."),
        ("anomaly", "dns-01", 305, "Open", "Unexpected CPU and memory pattern observed."),
    ]
    for i in range(86):
        kind = rng.choice(["network", "cpu", "memory", "disk", "anomaly"])
        example.append(
            (
                kind,
                rng.choice(NAMES),
                rng.randint(66, 2879),
                "Resolved",
                RULES[kind][0] + " during scheduled maintenance.",
            )
        )
    for kind, name, age, status, evidence in sorted(example, key=lambda e: -e[2]):
        t = now - age * 60
        history = [{"ts": t, "status": "Open", "note": "Detected by lab replay"}]
        if status != "Open":
            history.append({"ts": t + min(180, age * 30), "status": status, "note": ""})
        session.add(
            Incident(
                scope="lab",
                ts=t,
                updated=history[-1]["ts"],
                kind=kind,
                host=name,
                severity=RULES[kind][1],
                status=status,
                evidence=evidence,
                affected=descendants(GRAPH, name) if kind == "database" else [],
                history=history,
            )
        )
        session.add(
            Event(
                scope="lab",
                ts=t,
                host=name,
                kind="auth_failure" if kind in ("auth", "login") else kind,
                count=47 if kind == "auth" else 1,
                message=evidence,
                anomaly=kind in ("anomaly", "network", "cpu", "memory", "disk"),
            )
        )
