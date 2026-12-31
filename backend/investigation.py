"""Direct file-access evidence and time-limited, host-local correlations."""

from collections import Counter

from sqlalchemy import func, select

from .detection import Finding
from .models import CaseFile, Event, Receipt

TARGETS = {"folder": "Access Keys", "keys": "api-keys.txt", "passwords": "passwords.txt"}
CASE_KINDS = {
    "decoy_folder",
    "decoy_read",
    "binary_mismatch",
    "binary_network",
    "process_shift",
    "process_chain",
    "process_burst",
    "launch_change",
    "launch_script",
    "security_cluster",
    "defender_threat",
    "defender_health",
    "automation_change",
    "auth",
    "lockout",
    "audit_cleared",
}
FAMILIES = {
    "decoy": "decoy",
    "image_risk": "binary",
    "win_defender": "Defender",
    "process_start": "behavior",
    "launch_change": "behavior",
    "win_security": "Security",
    "win_login": "authentication",
}


def risk(image):
    if image.signature == "mismatch":
        return "binary_mismatch"
    if (
        image.signature == "no_embedded"
        and image.location in ("temp", "downloads")
        and image.tcp
        and image.sha256
    ):
        return "binary_network"
    return None


def inspect_report(db, batch, now, previous):
    status = dict(previous or {})
    if batch.checked / 1000 >= status.get("checked", 0) and batch.checked / 1000 <= now + 15:
        status.update(
            checked=batch.checked / 1000, state=batch.state, policy=batch.policy, dropped=batch.dropped
        )
    snap = batch.snapshot
    alerts = []
    count = 0

    def event(ts, kind, message):
        db.add(Event(host="local-host", scope="agents", ts=ts, kind=kind, message=message, anomaly=True))

    if snap and max(status.get("scanned", 0), now - 120) < snap.at / 1000 <= now + 15:
        images = []
        for image in snap.images:
            why = risk(image)
            item = image.model_dump()
            images.append({**item, "risk": why})
            if not why:
                continue
            key = "image:" + why + ":" + (image.sha256 or image.app[:48])
            seen = db.get(Receipt, key)
            if seen and seen.ts > now - 3600:
                continue
            db.merge(Receipt(id=key, ts=now))
            reason = (
                "Embedded signature digest mismatch"
                if why == "binary_mismatch"
                else f"No embedded signature · {image.tcp} non-loopback TCP connections"
            )
            text = f"{image.app} · {image.location} · {reason}"
            event(snap.at / 1000, "image_risk", text)
            alerts.append(
                Finding(
                    why,
                    "local-host",
                    text,
                    case={"app": image.app, "ts": snap.at / 1000, "image": item, "link": "image"},
                )
            )
            count += 1
        status.update(scanned=snap.at / 1000, images=images, total=snap.total)
    unique = {(e.record, e.at): e for e in batch.events}
    for e in sorted(unique.values(), key=lambda e: e.at):
        ts = e.at / 1000
        key = f"decoy:{e.record}:{e.at}"
        if not now - 7200 <= ts <= now + 15 or db.get(Receipt, key):
            continue
        db.add(Receipt(id=key, ts=now))
        folder = e.target == "folder"
        action = "listed" if folder else "read"
        text = f"{e.app} {action} {TARGETS[e.target]} · Windows 4663 · Record {e.record}"
        event(ts, "decoy", text)
        count += 1
        if ts >= now - 300:
            case = {
                "ts": ts,
                "app": e.app,
                "parent": e.parent,
                "target": e.target,
                "record": e.record,
                "link": "process" if e.image else "audit",
                "image": e.image.model_dump() if e.image else None,
            }
            alerts.append(Finding("decoy_folder" if folder else "decoy_read", "local-host", text, case=case))
    return status, alerts, count


def profile_for(case, status):
    if (
        not case
        or case.get("image")
        or not status
        or not case.get("app")
        or case["app"] in ("unknown", "other")
    ):
        return case
    if abs(status.get("scanned", 0) - case["ts"]) > 45:
        return case
    matches = [i for i in status.get("images", []) if i["app"] == case["app"]]
    if len(matches) == 1:
        return {**case, "link": "name", "image": matches[0]}
    return case


def local_events(start, end):
    return select(Event).where(
        Event.scope == "agents", Event.host == "local-host", Event.ts.between(start, end)
    )


def signals(db, start, end):
    rows = db.scalars(
        local_events(start, end)
        .where(Event.kind.in_(list(FAMILIES)), Event.anomaly | (Event.kind == "win_login"))
        .order_by(Event.ts.desc())
        .limit(256)
    )
    # A single login failure or an ordinary scheduled task change is not an escalation.
    rows = list(rows)
    burst = sum(e.kind == "win_login" for e in rows) >= 5
    return [
        e
        for e in rows
        if (e.kind != "win_login" or burst)
        and (e.kind != "win_security" or e.message.startswith(("Security 1102 ", "Security 4740 ")))
    ]


def correlate_local(db, now, alerts, first_id=0):
    if not any(a.kind in CASE_KINDS for a in alerts):
        return None
    db.flush()
    observed = signals(db, now - 420, now + 15)
    for last in observed:
        if last.ts < now - 300:
            break
        near = [e for e in observed if last.ts - 120 <= e.ts <= last.ts]
        families = {FAMILIES[e.kind] for e in near}
        if len(families) < 2 or not families.intersection({"behavior", "binary", "decoy"}):
            continue
        if not any(e.id > first_id for e in near):
            continue
        failures = Counter(e.source for e in near if e.kind == "win_login")
        if max(failures.values(), default=0) < 5:
            families.discard("authentication")
        if len(families) < 2:
            continue
        key = f"cluster:{last.id}:" + ",".join(sorted(families))
        if db.get(Receipt, key):
            return None
        db.add(Receipt(id=key, ts=now))
        text = (
            " + ".join(sorted(families))
            + " signals within two minutes on this PC. Timing alone does not establish a shared cause."
        )
        evidence = {}
        for signal in near:
            family = FAMILIES[signal.kind]
            if family in families and (family != "authentication" or failures[signal.source] >= 5):
                evidence.setdefault(family, signal.id)
        return Finding(
            "security_cluster",
            "local-host",
            text,
            case={"ts": last.ts, "link": "time", "signals": list(evidence.values())},
        )
    return None


def investigation_view(db, status, now, online):
    info = dict(status or {})
    info.setdefault("images", [])
    info.setdefault("total", 0)
    info.setdefault("state", "starting")
    if not online or (info["state"] == "armed" and not -15 <= now - info.get("checked", 0) <= 20):
        info["state"] = "stale"
    info["fresh"] = online and -15 <= now - info.get("scanned", 0) <= 50
    recent = db.scalars(
        local_events(now - 86400, now + 15)
        .where(Event.kind == "decoy")
        .order_by(Event.ts.desc(), Event.id.desc())
        .limit(5)
    )
    info["recent"] = [{"ts": r.ts, "message": r.message, "id": r.id} for r in recent]
    return info


def subject(row):
    if row.kind == "process_start":
        return row.message.partition(" → ")[2].partition(" · ")[0]
    if row.kind == "decoy":
        return row.message.rpartition(" · Windows 4663")[0].rsplit(" ", 2)[0].removesuffix(" listed")
    if row.kind == "image_risk":
        return row.message.partition(" · ")[0]
    if row.kind == "launch_change":
        parts = row.message.split(" · ")
        return parts[2] if len(parts) > 2 else None
    if row.kind == "task_launch":
        return row.message.partition("Configured action ")[2].partition(" · ")[0]
    return None


def timeline(db, case, now, app=None):
    when = case["ts"] if case else now
    focus = case.get("app") if case else app
    start, end = (when - 120, when + 120) if case else (now - 3600, now + 15)
    query = local_events(start, end)
    if not case:
        query = query.where(Event.message.icontains(app, autoescape=True))
    else:
        criteria = Event.anomaly | Event.kind.in_(("win_login", "win_defender", "win_security"))
        if focus:
            criteria = criteria | Event.message.icontains(focus, autoescape=True)
        query = query.where(criteria)
    rows = []
    keys = (case or {}).get("signals", [])
    if keys:
        query = query.order_by(Event.id.in_(keys).desc())
    if case:
        query = query.order_by(func.abs(Event.ts - when))
    for e in db.scalars(query.order_by(Event.ts.desc(), Event.id.desc()).limit(512)):
        same = focus and focus not in ("unknown", "other") and subject(e) == focus
        if not same and not case:
            continue
        exact = (
            case
            and e.kind == "decoy"
            and case.get("record")
            and e.message.endswith(f" · Record {case['record']}")
            and e.ts == when
        )
        rows.append(
            {
                "ts": e.ts,
                "kind": e.kind,
                "message": e.message,
                "anomaly": e.anomaly,
                "link": "audit" if exact else "name" if same else "time",
                "id": e.id,
            }
        )
    if case:
        rows.sort(
            key=lambda r: (r["link"] != "audit", r["id"] not in keys, not r["anomaly"], abs(r["ts"] - when))
        )
    return sorted(rows[:12], key=lambda r: r["ts"])


def case_details(db, row, now):
    saved = db.get(CaseFile, row.id)
    case = saved.data if saved else {"ts": row.ts, "link": "time"}
    return {**case, "timeline": timeline(db, case, now)}
