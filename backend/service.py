import random
import threading
import time
from collections import defaultdict, deque

from prometheus_client import Counter, Gauge
from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from . import lab, notifications
from .behavior import ingest_behavior
from .detection import RULES, Baseline, Finding, LoginWindow, correlate, prioritize
from .investigation import correlate_local, inspect_report, profile_for
from .memory import diagnose
from .models import (
    Base,
    BehaviorState,
    CaseFile,
    Delivery,
    Event,
    Host,
    Incident,
    MemoryEvidence,
    Receipt,
    Report,
    Sample,
    Trial,
)
from .windows import ingest_windows

INGESTED = Counter("sentinelflow_signals", "Processed signals", ["scope"])
DETECTED = Counter("sentinelflow_findings", "Detected findings", ["scope", "severity"])
ACTIVE = Gauge("sentinelflow_active_incidents", "Unresolved incidents", ["scope"])
ONLINE = Gauge("sentinelflow_online_hosts", "Reporting hosts", ["scope"])
UTILIZATION = Gauge(
    "sentinelflow_agent_utilization_percent", "Latest reported utilization", ["host", "resource"]
)
THROUGHPUT = Gauge("sentinelflow_agent_network_bits_per_second", "Inbound plus outbound traffic", ["host"])


def as_dict(row):
    return {c.name: getattr(row, c.name) for c in row.__table__.columns}


def describe(row, memory=None):
    title, _, action = RULES[row.kind]
    result = {**as_dict(row), "title": title, "action": action}
    if memory:
        result["memory"] = memory
        result["action"] = " ".join(memory["steps"])
    return result


class Operations:
    def __init__(self, url):
        options = {}
        if url.startswith("sqlite"):
            options["connect_args"] = {"check_same_thread": False}
            if ":memory:" in url:
                options["poolclass"] = StaticPool
        self.engine = create_engine(url, pool_pre_ping=True, **options)
        self.lock = threading.RLock()
        self.revision = 0
        self.frame = 0

    def start(self):
        Base.metadata.create_all(self.engine)
        now = time.time()
        with self.lock, Session(self.engine) as db, db.begin():
            notifications.initialize(db)
            if not db.scalar(select(Host).where(Host.scope == "lab").limit(1)):
                lab.seed(db, now)
            else:
                last = db.scalar(select(func.max(Event.ts)).where(Event.scope == "lab"))
                if not last or now - last > 600:
                    lab.replay(db, now, last or 0)
            self.restore(db, now)
            self.gauges(db)

    def restore(self, db, now):
        self.logins = LoginWindow()
        self.baselines = defaultdict(Baseline)
        self.memory_history = deque(maxlen=7)
        self.latest_memory = None
        self.windows_status = {}
        self.behavior_status = None
        self.inspection = None
        for host in db.scalars(select(Host)):
            samples = db.execute(
                select(Event.sample, Event.anomaly)
                .where(
                    Event.host == host.name,
                    Event.scope == host.scope,
                    Event.sample.is_not(None),
                )
                .order_by(Event.ts.desc())
                .limit(120)
            ).all()
            baseline = self.baselines[host.scope, host.name]
            for data, flagged in reversed(samples):
                if data.get("ml_outlier"):
                    continue
                sample = Sample(**data)
                # Legacy rows with a threshold alert still have useful channels.
                if not flagged or None in baseline.masked(sample):
                    baseline.learn(sample)
        for e in db.scalars(
            select(Event)
            .where(Event.ts > now - 300, Event.kind == "auth_failure", Event.source.is_not(None))
            .order_by(Event.ts)
        ):
            self.logins.record((e.scope, e.host, e.source), e.ts)

    def gauges(self, db):
        for scope in ("lab", "agents"):
            ACTIVE.labels(scope).set(
                len(
                    db.scalars(
                        select(Incident.id).where(Incident.scope == scope, Incident.status != "Resolved")
                    ).all()
                )
            )
            ONLINE.labels(scope).set(
                len(db.scalars(select(Host.name).where(Host.scope == scope, Host.online)).all())
            )
        for host in db.scalars(select(Host).where(Host.scope == "agents", Host.sample.is_not(None))):
            # An offline host has no current reading. Never graph stale values as live.
            if not host.sample:
                continue
            for key in ("cpu", "memory", "disk"):
                if host.online:
                    UTILIZATION.labels(host.name, key).set(host.sample[key])
                else:
                    UTILIZATION.remove(host.name, key)
            if host.online:
                THROUGHPUT.labels(host.name).set(host.sample["network"] * 1e6)
            else:
                THROUGHPUT.remove(host.name)

    def save_finding(self, db, scope, finding, ts, fresh):
        existing = None
        if not fresh:
            existing = db.scalar(
                select(Incident)
                .where(
                    Incident.scope == scope,
                    Incident.host == finding.host,
                    Incident.kind == finding.kind,
                    Incident.status != "Resolved",
                )
                .order_by(Incident.ts.desc())
                .limit(1)
            )
        if (
            existing
            and finding.case
            and finding.kind in ("decoy_read", "decoy_folder", "binary_network", "binary_mismatch")
        ):
            previous = db.get(CaseFile, existing.id)
            if (
                not previous
                or ts - previous.ts > 60
                or any(finding.case.get(field) != previous.data.get(field) for field in ("app", "target"))
            ):
                existing = None
        if existing:
            existing.updated = ts
            existing.evidence = finding.evidence
            existing.affected = sorted(set(existing.affected).union(finding.affected or []))
            notifications.notify(db, existing, ts, new=False)
            return existing
        severity = RULES[finding.kind][1]
        incident = Incident(
            scope=scope,
            ts=ts,
            updated=ts,
            kind=finding.kind,
            host=finding.host,
            severity=severity,
            evidence=finding.evidence,
            affected=finding.affected or [],
            status="Open",
            history=[{"ts": ts, "status": "Open", "note": "Detection engine"}],
        )
        db.add(incident)
        if scope == "agents":
            db.flush()
            notifications.notify(db, incident, ts)
        DETECTED.labels(scope, severity).inc()
        return incident

    def live_memory(self, now):
        if self.latest_memory and now - self.latest_memory["ts"] <= 25:
            return self.latest_memory

    def process(self, db, reports, scope, ts, fresh=False):
        hosts = {h.name: h for h in db.scalars(select(Host).where(Host.scope == scope))}
        findings = {}
        failures = []
        extra = 0
        watermark = 0
        if scope == "agents" and any(r.investigation or r.behavior or r.windows for r in reports):
            watermark = db.scalar(select(func.max(Event.id))) or 0
        for r in reports:
            if r.kind == "investigation":
                if scope != "agents":
                    raise ValueError("Local investigation data cannot be simulated")
                self.inspection, alerts, count = inspect_report(db, r.investigation, ts, self.inspection)
                extra += count
                for alert in alerts:
                    findings[alert.kind, alert.case["app"], alert.case.get("target")] = alert
                continue
            if scope == "agents" and r.host == "local-host" and r.kind == "metrics":
                if r.behavior:
                    last_scan = (self.behavior_status or {}).get("scan_state", "waiting")
                    self.behavior_status, alerts, count = ingest_behavior(db, r, ts)
                    self.behavior_status["scan_state"] = (
                        r.behavior.plans.state if r.behavior.plans else last_scan
                    )
                    extra += count
                    for alert in alerts:
                        findings[alert.kind, r.host] = alert
                else:
                    self.behavior_status = None
                self.windows_status = {}
                if r.windows:
                    self.windows_status, windows_alerts, count = ingest_windows(db, r, ts)
                    extra += count
                    for alert in windows_alerts:
                        findings[alert.kind, r.host] = alert
            if scope == "agents" and r.host == "local-host" and r.kind in ("metrics", "down"):
                if r.memory_profile:
                    # Keep advice available during recovery while the operator is investigating.
                    active = r.sample.memory < 85 and db.scalar(
                        select(Incident.id)
                        .where(
                            Incident.scope == scope,
                            Incident.host == r.host,
                            Incident.kind == "memory",
                            Incident.status != "Resolved",
                        )
                        .limit(1)
                    )
                    self.latest_memory = diagnose(
                        self.memory_history, r.memory_profile, r.sample.memory, ts, investigating=bool(active)
                    )
                else:
                    self.memory_history.clear()
                    self.latest_memory = None
            host = hosts.get(r.host)
            if not host:
                host = Host(name=r.host, scope=scope, platform=r.platform, dependencies=[], online=True)
                db.add(host)
                hosts[r.host] = host
            if r.dependencies is not None:
                host.dependencies = list(dict.fromkeys(r.dependencies))
            host.online = r.kind != "down"
            if host.online or host.seen is None:
                host.seen = ts
            e = Event(
                ts=ts,
                host=r.host,
                scope=scope,
                kind=r.kind,
                message=r.message or r.kind.replace("_", " ").capitalize(),
                source=str(r.source) if r.source else None,
            )
            db.add(e)
            finding = None
            if r.kind == "metrics":
                host.sample = e.sample = r.sample.model_dump()
                e.message = f"CPU {r.sample.cpu:g}% · RAM {r.sample.memory:g}% · Disk {r.sample.disk:g}% · {r.sample.network:g} Mbps"
                detected = self.baselines[scope, r.host].assess(r.host, r.sample)
                e.anomaly = bool(detected)
                for alert in detected:
                    findings[alert.kind, r.host] = alert
                    if alert.kind in ("network", "anomaly"):
                        e.sample = {**host.sample, "ml_outlier": True}
            elif r.kind == "auth_failure":
                n = self.logins.record((scope, r.host, e.source), ts)
                if n >= 5:
                    finding = Finding(
                        "auth", r.host, f"{n} failed sign-ins from {e.source} within five minutes."
                    )
            elif r.kind in ("down", "db_error", "service_error"):
                kind = {"down": "outage", "db_error": "database", "service_error": "service"}[r.kind]
                failures.append(Finding(kind, r.host, e.message))
            if finding:
                findings[finding.kind, r.host] = finding

        if failures:
            graph = {name: h.dependencies for name, h in hosts.items()}
            # Fold recent outages reported in separate agent requests into a common parent.
            recent = (
                []
                if fresh
                else list(
                    db.scalars(
                        select(Incident)
                        .where(
                            Incident.scope == scope,
                            Incident.status != "Resolved",
                            Incident.updated >= ts - 60,
                            Incident.kind.in_(["outage", "database", "service"]),
                        )
                        .order_by(Incident.ts)
                    )
                )
            )
            previously = [Finding(i.kind, i.host, i.evidence) for i in recent]
            new_hosts = {f.host for f in failures}
            for f in correlate(graph, previously + failures):
                if new_hosts.isdisjoint([f.host, *f.affected]):
                    continue
                for prior in recent:
                    if prior.host in f.affected:
                        prior.status = "Resolved"
                        prior.updated = ts
                        prior.history = prior.history + [
                            {
                                "ts": ts,
                                "status": "Resolved",
                                "note": f"Correlated with upstream failure on {f.host}",
                            }
                        ]
                        f.affected = sorted(set(f.affected + prior.affected))
                findings[f.kind, f.host] = f
        if scope == "agents" and findings:
            cluster = correlate_local(
                db, ts, [f for f in findings.values() if f.host == "local-host"], watermark
            )
            if cluster:
                findings[cluster.kind, cluster.host] = cluster
        incidents = []
        for f in prioritize(findings.values()):
            incident = self.save_finding(db, scope, f, ts, fresh)
            incidents.append(incident)
            if f.case:
                db.flush()
                db.merge(
                    CaseFile(
                        incident_id=incident.id, ts=f.case["ts"], data=profile_for(f.case, self.inspection)
                    )
                )
        db.flush()
        for row in incidents:
            if (
                scope == "agents"
                and row.kind == "memory"
                and row.host == "local-host"
                and self.latest_memory
                and self.latest_memory["ts"] == ts
                and self.latest_memory["high"]
            ):
                db.merge(MemoryEvidence(incident_id=row.id, ts=ts, details=self.latest_memory))
        INGESTED.labels(scope).inc(len(reports) + extra)
        return incidents

    def ingest(self, reports, scope="agents", scenario=None, receipt=None):
        with self.lock:
            try:
                ts = time.time()
                with Session(self.engine) as db, db.begin():
                    if receipt and db.get(Receipt, receipt):
                        return {"duplicate": True}
                    if receipt:
                        db.add(Receipt(id=receipt, ts=ts))
                    if scenario == "auth":
                        self.logins.failures.pop(("lab", "linux-srv-01", "192.0.2.42"), None)
                    started = time.perf_counter()
                    rows = self.process(db, reports, scope, ts, fresh=bool(scenario))
                    ids = [r.id for r in rows]
                    result = {"incidents": ids}
                    if scenario:
                        expected = int(scenario != "normal")
                        detected = int(bool(expected and any(r.kind == scenario for r in rows)))
                        trial = Trial(
                            ts=ts,
                            scenario=scenario,
                            expected=expected,
                            detected=detected,
                            false_positives=len(rows) - detected,
                            events=len(reports),
                            duration_ms=round((time.perf_counter() - started) * 1000, 2),
                            incidents=ids,
                        )
                        db.add(trial)
                        db.flush()
                        result = as_dict(trial)
                    self.gauges(db)
                self.revision += 1
                return result
            except Exception:
                with Session(self.engine) as db:
                    self.restore(db, time.time())
                raise

    def tick(self):
        with self.lock, Session(self.engine) as db, db.begin():
            now = time.time()
            self.logins.expire(now)
            stale = [
                Report(host=h.name, kind="down", message="No agent heartbeat for over 60 seconds")
                for h in db.scalars(
                    select(Host).where(Host.scope == "agents", Host.online, Host.seen < now - 60)
                )
            ]
            if stale:
                self.process(db, stale, "agents", now)
            self.frame += 1
            # Only simulated systems are updated here. Never synthesize an agent heartbeat.
            offline = set(
                db.scalars(
                    select(Incident.host).where(
                        Incident.scope == "lab", Incident.status != "Resolved", Incident.kind == "outage"
                    )
                )
            )
            for h in db.scalars(select(Host).where(Host.scope == "lab")):
                h.online = h.name not in offline
                if h.online:
                    h.seen = now
            name = random.choice([n for n in lab.NAMES if n not in offline])
            sample = lab.normal(name, random)
            self.process(db, [Report(host=name, kind="metrics", sample=sample)], "lab", now)
            if self.frame % 3 == 0:
                db.add(
                    Event(
                        ts=now,
                        scope="lab",
                        host=name,
                        kind="security",
                        message=random.choice(lab.SECURITY),
                        count=random.randint(1, 4),
                    )
                )
            if self.frame % 30 == 0:
                db.add(
                    Event(
                        ts=now,
                        scope="lab",
                        host=name,
                        kind="info",
                        message=random.choice(lab.SYSTEM),
                        count=random.randint(15, 90),
                    )
                )
            if self.frame % 360 == 0:
                db.execute(delete(Event).where(Event.ts < now - 7 * 86400))
                db.execute(delete(Receipt).where(Receipt.ts < now - 7 * 86400))
                db.execute(delete(MemoryEvidence).where(MemoryEvidence.ts < now - 7 * 86400))
                db.execute(delete(CaseFile).where(CaseFile.ts < now - 7 * 86400))
                db.execute(delete(Delivery).where(Delivery.created < now - 7 * 86400))
                db.execute(delete(BehaviorState).where(BehaviorState.ts < now - 14 * 86400))
            self.gauges(db)
            self.revision += 1

    def change(self, incident_id, update):
        with self.lock, Session(self.engine) as db, db.begin():
            row = db.get(Incident, incident_id)
            if row is None:
                return None
            row.updated = time.time()
            row.status = update.status or row.status
            row.history = row.history + [
                {"ts": row.updated, "status": row.status, "note": update.note.strip()}
            ]
            if row.scope == "lab" and row.kind == "outage":
                host = db.get(Host, ("lab", row.host))
                db.flush()
                host.online = (
                    db.scalar(
                        select(Incident.id)
                        .where(
                            Incident.scope == "lab",
                            Incident.host == row.host,
                            Incident.kind == "outage",
                            Incident.status != "Resolved",
                        )
                        .limit(1)
                    )
                    is None
                )
            self.gauges(db)
            self.revision += 1
            snapshot = db.get(MemoryEvidence, row.id) if row.kind == "memory" else None
            return describe(row, snapshot.details if snapshot else None)
