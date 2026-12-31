"""Validate, deduplicate and classify local Windows metadata by event time."""

from sqlalchemy import func, select

from .detection import Finding
from .models import Event, Receipt

CHANNELS = {
    "security": ("win_security", "win_login", "decoy"),
    "defender": ("win_defender",),
    "system": ("win_system",),
    "tasks": ("win_task",),
}
WINDOWS_KINDS = tuple(kind for kinds in CHANNELS.values() for kind in kinds)
SECURITY_KINDS = (
    "auth_failure",
    "security",
    "win_login",
    "win_security",
    "win_defender",
    "decoy",
    "image_risk",
)
SECURITY = {
    4625: ("Failed sign-in", None),
    4740: ("Account locked", "lockout"),
    1102: ("Security audit log cleared", "audit_cleared"),
    4698: ("Scheduled task created", "automation_change"),
    4702: ("Scheduled task updated", "automation_change"),
    4699: ("Scheduled task deleted", "automation_change"),
}
DEFENDER = {
    1116: ("Threat or potentially unwanted software detected", "defender_threat"),
    1117: ("Protection action recorded", None),
    1118: ("Protection action failed", "defender_health"),
    1119: ("Critical protection action failure", "defender_health"),
    5000: ("Real-time protection enabled", None),
    5001: ("Real-time protection disabled", "defender_health"),
    5007: ("Configuration changed", None),
    5008: ("Protection engine error", "defender_health"),
    2000: ("Security intelligence updated", None),
    2010: ("Security intelligence update activity", None),
    1150: ("Antivirus health report", None),
}


def classify(channel, entry):
    code = entry.code
    if channel == "security":
        return SECURITY.get(code, (None, None))
    if channel == "defender":
        return DEFENDER.get(code, (None, None))
    if channel == "tasks":
        return f"Scheduled task last ran · Reference {entry.record:012x}", None
    if entry.level == 1:
        return "Critical system event", "windows_critical"
    if entry.level == 2:
        return "System error", "windows_error"
    if code == 7045:
        return "Service installed", "automation_change"
    if code == 7040:
        return "Service start type changed", None
    return None, None


def ingest_windows(db, report, now):
    statuses, findings = {}, {}
    pending = {}
    for batch in report.windows:
        statuses[batch.channel] = {
            "state": batch.state,
            "checked": batch.checked / 1000,
            "visible": batch.visible,
        }
        for row in batch.events:
            # A record number can be reused after log rotation or clearing.
            if now - 7200 <= row.at / 1000 <= now + 15:
                pending[f"windows:{batch.channel}:{row.record}:{row.at}"] = (batch.channel, row)
    if not pending:
        return statuses, [], 0
    known = set(db.scalars(select(Receipt.id).where(Receipt.id.in_(list(pending)))))
    auth = set()
    accepted = 0
    for key, (channel, row) in sorted(pending.items(), key=lambda p: p[1][1].at):
        if key in known:
            continue
        label, alert = classify(channel, row)
        if not label:
            continue
        accepted += 1
        db.add(Receipt(id=key, ts=now))
        ts = row.at / 1000
        login = channel == "security" and row.code == 4625
        message = label
        if channel != "tasks":
            message = f"{channel.title()} {row.code} · {label} · Record {row.record}"
        source = str(row.source) if row.source else None
        recent = ts > now - 300
        event = Event(
            host=report.host,
            scope="agents",
            ts=ts,
            kind="win_login" if login else CHANNELS[channel][0],
            message=message,
            source=source,
            anomaly=bool(alert),
        )
        db.add(event)
        # Backfill supplies context. Only recent evidence can open a live incident.
        if recent and alert:
            findings[alert] = Finding(alert, report.host, message)
        if recent and login:
            auth.add(source)

    if auth:
        db.flush()
        groups = db.execute(
            select(Event.source, func.count(Event.id))
            .where(
                Event.scope == "agents",
                Event.host == report.host,
                Event.kind == "win_login",
                Event.ts > now - 300,
                Event.ts <= now + 15,
            )
            .group_by(Event.source)
        )
        for source, count in groups:
            if source in auth and count >= 5:
                origin = f"from {source}" if source else "without a reported remote address"
                findings["auth"] = Finding(
                    "auth",
                    report.host,
                    f"{count} Windows 4625 sign-in failures {origin} within five minutes.",
                )
    return statuses, list(findings.values()), accepted


def channel_view(db, statuses, now, online):
    counts = dict(
        db.execute(
            select(Event.kind, func.count(Event.id))
            .where(
                Event.scope == "agents",
                Event.host == "local-host",
                Event.ts >= now - 3600,
                Event.kind.in_(WINDOWS_KINDS),
            )
            .group_by(Event.kind)
        ).all()
    )
    result = {}
    for channel, status in statuses.items():
        age = now - status["checked"]
        state = status["state"]
        if not online or (state != "error" and not -15 <= age <= (75 if channel == "tasks" else 30)):
            state = "stale"
        result[channel] = {
            **status,
            "state": state,
            "count": sum(counts.get(kind, 0) for kind in CHANNELS[channel]),
        }
    return result
