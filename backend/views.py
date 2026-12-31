import time

from sqlalchemy import or_, select, tuple_
from sqlalchemy.orm import Session

from .behavior import BEHAVIOR_KINDS, behavior_view
from .investigation import investigation_view
from .models import Event, Host, Incident, MemoryEvidence, Trial
from .service import as_dict, describe
from .windows import CHANNELS, SECURITY_KINDS, WINDOWS_KINDS, channel_view


def overview(ops, scope, hours):
    with ops.lock, Session(ops.engine) as db:
        now = time.time()
        window = hours * 3600
        start = now - window
        bins = 96 if hours == 24 else 72 if hours == 6 else 60
        series = [{"system": 0, "security": 0, "anomalies": 0, "incidents": 0, "cpu": 0} for _ in range(bins)]
        prev = {"events": 0, "anomalies": 0}
        data = db.execute(
            select(Event.ts, Event.count, Event.kind, Event.anomaly, Event.sample)
            .where(Event.scope == scope, Event.ts >= start - window)
            .order_by(Event.ts)
        )
        for ts, count, kind, anomaly, sample in data:
            if ts < start:
                prev["events"] += count
                prev["anomalies"] += int(anomaly)
                continue
            point = series[min(bins - 1, int((ts - start) / window * bins))]
            group = "security" if kind in SECURITY_KINDS else "system"
            point[group] += count
            point["anomalies"] += int(anomaly)
            if sample:
                point["cpu"] = max(point["cpu"], sample["cpu"])
        incidents = []
        for row, memory in db.execute(
            select(Incident, MemoryEvidence.details)
            .outerjoin(MemoryEvidence, MemoryEvidence.incident_id == Incident.id)
            .where(
                Incident.scope == scope, or_(Incident.ts >= now - 7 * 86400, Incident.status != "Resolved")
            )
            .order_by(Incident.ts.desc(), Incident.id.desc())
        ):
            incidents.append(describe(row, memory))
            if row.ts >= start:
                series[min(bins - 1, int((row.ts - start) / window * bins))]["incidents"] += 1
        hosts = [
            {**as_dict(h), "baseline": ops.baselines[scope, h.name].status()}
            for h in db.scalars(select(Host).where(Host.scope == scope).order_by(Host.name))
        ]
        if scope == "agents":
            for host in hosts:
                if host["name"] == "local-host":
                    if host["online"] and (live := ops.live_memory(now)):
                        host["memory"] = live
                    if ops.windows_status:
                        host["windows"] = channel_view(db, ops.windows_status, now, host["online"])
                    if ops.behavior_status:
                        host["behavior"] = behavior_view(db, ops.behavior_status, now, host["online"])
                    if ops.inspection:
                        host["investigation"] = investigation_view(db, ops.inspection, now, host["online"])
        trials = (
            [as_dict(t) for t in db.scalars(select(Trial).order_by(Trial.id.desc()).limit(100))]
            if scope == "lab"
            else []
        )
        return {
            "now": now,
            "scope": scope,
            "hours": hours,
            "revision": ops.revision,
            "hosts": hosts,
            "incidents": incidents,
            "trials": trials,
            "previous": prev,
            "series": series,
        }


def logs(ops, scope, q, kind, before, host, hours):
    with ops.lock, Session(ops.engine) as db:
        stmt = select(Event).where(Event.scope == scope, Event.ts >= time.time() - hours * 3600)
        if before:
            pivot = db.get(Event, before)
            if not pivot or pivot.scope != scope:
                return []
            stmt = stmt.where(tuple_(Event.ts, Event.id) < (pivot.ts, pivot.id))
        if host:
            stmt = stmt.where(Event.host == host)
        if q:
            stmt = stmt.where(
                or_(
                    *(
                        c.icontains(q, autoescape=True)
                        for c in (Event.message, Event.host, Event.source, Event.kind)
                    )
                )
            )
        if kind == "anomalies":
            stmt = stmt.where(Event.anomaly)
        elif kind == "security":
            stmt = stmt.where(Event.kind.in_(SECURITY_KINDS))
        elif kind == "auth_failure":
            stmt = stmt.where(Event.kind.in_(("auth_failure", "win_login")))
        elif kind == "windows":
            stmt = stmt.where(Event.kind.in_(WINDOWS_KINDS))
        elif kind == "behavior":
            stmt = stmt.where(Event.kind.in_(BEHAVIOR_KINDS))
        elif kind == "behavior_alert":
            stmt = stmt.where(Event.kind.in_(BEHAVIOR_KINDS), Event.anomaly)
        elif kind == "win_security":
            stmt = stmt.where(Event.kind.in_(CHANNELS["security"]))
        elif kind:
            stmt = stmt.where(Event.kind == kind)
        return [as_dict(e) for e in db.scalars(stmt.order_by(Event.ts.desc(), Event.id.desc()).limit(100))]


def host_history(ops, scope, host):
    with ops.lock, Session(ops.engine) as db:
        return [
            {"ts": ts, **{k: v for k, v in sample.items() if k != "ml_outlier"}}
            for ts, sample in db.execute(
                select(Event.ts, Event.sample)
                .where(Event.scope == scope, Event.host == host, Event.sample.is_not(None))
                .order_by(Event.ts.desc())
                .limit(120)
            ).all()[::-1]
        ]
