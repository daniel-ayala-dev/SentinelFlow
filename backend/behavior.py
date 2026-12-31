"""Local behavior rules. Use event time and prior observations, never script text."""

from sqlalchemy import func, select

from .detection import Finding
from .models import BehaviorState, Event, Receipt

BEHAVIOR_KINDS = ("process_start", "task_launch", "launch_change")
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
DOCUMENT_APPS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    "acrobat.exe",
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
    "brave.exe",
}
LABELS = {"task": "Scheduled task", "run": "Registry startup", "folder": "Startup folder"}
DAY = 86400


def assess(app, parent, hour, ts, history):
    """A first sighting alone is informational. Learn from the preceding 14 days."""
    if app in SHELLS and parent in DOCUMENT_APPS:
        return "process_chain", "Document or browser application started a command interpreter"
    if app == "other":
        return None, "Unclassified executable"
    repeat = sum(1 for at, _, p in history if p == parent and ts - 60 < at <= ts) + 1
    if parent not in (app, "unknown", "other") and repeat >= (8 if app in SHELLS else 15):
        return "process_burst", f"{repeat} launches from this parent in 60 seconds"
    if not history:
        return None, "First observed"
    if len(history) >= 8 and len({int(at // DAY) for at, _, _ in history}) >= 3:
        parents = {p for _, _, p in history} - {"other", "unknown"}
        if parents and parent not in parents | {"unknown", "other"}:
            return "process_shift", f"New parent compared with {len(history)} prior launches"
        if all(min(abs(hour - h), 24 - abs(hour - h)) > 3 for _, h, _ in history):
            return "process_shift", f"Unusual local hour compared with {len(history)} prior launches"
    return None, "Observed launch"


def inventory(db, plans, now, emit):
    row = db.get(BehaviorState, "inventory")
    previous = row.data if row else {}
    if not plans or plans.state == "error" or plans.checked / 1000 <= (row.ts if row else 0):
        return previous
    ts = plans.checked / 1000
    if not now - 7200 <= ts <= now + 15:
        return previous
    current = {f"{p.source}:{p.ref}": p.model_dump() for p in plans.items}
    # Do not infer removal from a failed/partial scan.
    if plans.state != "connected":
        return previous
    if row:
        for key, item in current.items():
            old = previous.get(key)
            action = None
            if not old:
                action = "Added"
            elif item["tag"] != old["tag"]:
                action = "Modified"
            elif item["enabled"] != old["enabled"]:
                action = "Enabled" if item["enabled"] else "Disabled"
            if action:
                alert = None
                if item["enabled"]:
                    alert = "launch_script" if item["mode"] in ("script", "inline") else "launch_change"
                label = LABELS[item["source"]]
                emit(
                    ts,
                    "launch_change",
                    f"{action} · {label} · {item['app']} · {item['mode']} · {item['ref']}",
                    alert,
                )
            last = item["last"] / 1000
            runs = [] if action else [r for r in old.get("runs", []) if r[0] >= now - 14 * DAY]
            if (
                item["source"] == "task"
                and item["last"] > (old or {}).get("last", 0)
                and row.ts - 1 <= last <= ts + 1
            ):
                shift, reason = assess("scheduled", "scheduled", item["hour"], last, runs)
                context = f" · {reason}" if shift else ""
                emit(
                    last,
                    "task_launch",
                    f"Task {item['ref']} ran · Configured action {item['app']} · {item['mode']}{context}",
                    shift,
                )
                runs.append([last, item["hour"], "scheduled"])
            if runs:
                item["runs"] = runs[-128:]
        for key in previous.keys() - current.keys():
            item = previous[key]
            emit(ts, "launch_change", f"Removed · {LABELS[item['source']]} · {item['app']} · {item['ref']}")
    db.merge(BehaviorState(key="inventory", ts=ts, data=current))
    return current


def ingest_behavior(db, report, now):
    data = report.behavior
    findings, new_events = {}, []

    def emit(ts, kind, text, alert=None):
        event = Event(scope="agents", host=report.host, ts=ts, kind=kind, message=text, anomaly=bool(alert))
        new_events.append(event)
        db.add(event)
        if alert and ts >= now - 300:
            app = (
                text.split(" · ")[2]
                if kind == "launch_change"
                else text.partition(" → ")[2].partition(" · ")[0]
            )
            case = {"ts": ts, "link": "time"}
            if app:
                case["app"] = app
            findings[alert] = Finding(alert, report.host, text, case=case)

    entries = inventory(db, data.plans, now, emit)
    pending = {f"launch:{p.ref}": p for p in data.starts if now - 7200 <= p.at / 1000 <= now + 15}
    if pending:
        known = set(db.scalars(select(Receipt.id).where(Receipt.id.in_(list(pending)))))
        histories = {}
        for key, launch in sorted(pending.items(), key=lambda kv: kv[1].at):
            if key in known:
                continue
            db.add(Receipt(id=key, ts=now))
            ts, app, parent = launch.at / 1000, launch.app.lower(), launch.parent.lower()
            profile = "app:" + app
            if profile not in histories:
                saved = db.get(BehaviorState, profile)
                histories[profile] = saved.data["starts"] if saved else []
            recent = [r for r in histories[profile] if r[0] >= now - 14 * DAY]
            prior = [r for r in recent if r[0] <= ts]
            alert, reason = assess(app, parent, launch.hour, ts, prior)
            emit(ts, "process_start", f"{parent} → {app} · {reason}", alert)
            histories[profile] = sorted([*recent, [ts, launch.hour, parent]])[-128:]
        for key, history in histories.items():
            db.merge(BehaviorState(key=key, ts=history[-1][0], data={"starts": history}))
    db.flush()
    inventory_row = db.get(BehaviorState, "inventory")
    summary = {
        "state": data.state,
        "checked": data.checked / 1000,
        "dropped": data.dropped,
        "scanned": inventory_row.ts if inventory_row else 0,
        "tasks": sum(item["source"] == "task" for item in entries.values()),
        "startup": sum(item["source"] != "task" for item in entries.values()),
        "scripts": [
            {field: item[field] for field in ("ref", "source", "app", "mode", "enabled")}
            for item in entries.values()
            if item["mode"] in ("script", "inline")
        ],
    }
    return summary, list(findings.values()), len(new_events)


def behavior_view(db, status, now, online):
    info = dict(status)
    if not online or (info["state"] in ("connected", "sampled") and not -15 <= now - info["checked"] <= 40):
        info["state"] = "stale"
    if not online or now - info["scanned"] > 90:
        info["scan_state"] = "stale"
    info["programs"] = db.scalar(
        select(func.count())
        .select_from(BehaviorState)
        .where(BehaviorState.key.startswith("app:"), BehaviorState.ts >= now - 14 * DAY)
    )
    query = select(Event).where(
        Event.scope == "agents",
        Event.host == "local-host",
        Event.kind.in_(BEHAVIOR_KINDS),
        Event.ts >= now - 3600,
    )
    items = list(db.scalars(query.order_by(Event.ts.desc(), Event.id.desc()).limit(5)))
    info["recent"] = [{"ts": e.ts, "message": e.message, "anomaly": e.anomaly, "id": e.id} for e in items]
    return info
