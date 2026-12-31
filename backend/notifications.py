"""Persistent outbox for independent, authenticated Windows and Telegram delivery."""

import os
import secrets
import time
from typing import Literal

from fastapi import Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .detection import RULES
from .models import AlertChannel, Delivery

Channel = Literal["desktop", "telegram"]
PENDING = ("queued", "sending", "retry")
MAX_AGE = 3600
LEASE_TIME = 35


def initialize(db):
    for name in ("desktop", "telegram"):
        if not db.get(AlertChannel, name):
            db.add(AlertChannel(name=name, enabled=name == "desktop"))


def enqueue(db, channel, ts, incident=None):
    item = Delivery(
        channel=channel,
        incident=incident.id if incident else None,
        kind=incident.kind if incident else "test",
        severity=incident.severity if incident else "Test",
        created=ts,
        due=ts,
        updated=ts,
        state="queued",
    )
    db.add(item)
    return item


def notify(db, incident, ts, new=True):
    if incident.scope != "agents":
        return
    if not new and incident.kind not in ("decoy_read", "decoy_folder"):
        return
    for cfg in db.scalars(select(AlertChannel).where(AlertChannel.enabled)):
        if cfg.name == "telegram" and not cfg.destination:
            continue
        if not new and db.scalar(
            select(Delivery.id)
            .where(
                Delivery.channel == cfg.name, Delivery.incident == incident.id, Delivery.created >= ts - 10
            )
            .limit(1)
        ):
            continue
        enqueue(db, cfg.name, ts, incident)


def close_pending(db, name, now, reason, cutoff=None):
    stmt = update(Delivery).where(Delivery.channel == name, Delivery.state.in_(PENDING))
    if cutoff is not None:
        stmt = stmt.where(Delivery.created < cutoff)
    db.execute(stmt.values(state=reason, updated=now, lease=None))


def claim(db, channel, pair, now):
    cfg = db.get(AlertChannel, channel)
    if channel == "telegram" and cfg.destination != pair:
        # Jobs intended for a previous private chat must not follow a new pairing.
        close_pending(db, channel, now, "cancelled")
        cfg.destination = pair
        cfg.enabled = False
    if now - cfg.heartbeat >= 8:
        cfg.heartbeat = now
        close_pending(db, channel, now, "expired", now - MAX_AGE)
    if not cfg.enabled or (channel == "telegram" and not pair):
        return None
    row = db.scalar(
        select(Delivery)
        .where(
            Delivery.channel == channel,
            Delivery.state.in_(PENDING),
            Delivery.due <= now,
            Delivery.created >= now - MAX_AGE,
        )
        .order_by(
            Delivery.kind.in_(("decoy_folder", "decoy_read")).desc(),
            Delivery.severity.in_(("High", "Critical")).desc(),
            Delivery.id,
        )
        .limit(1)
    )
    if not row:
        return None
    row.state = "sending"
    row.lease = secrets.token_hex(16)
    row.due = now + LEASE_TIME
    row.attempts += 1
    row.updated = now
    if row.incident:
        title = row.severity + " | #" + str(row.incident)
        body = RULES[row.kind][0]
    else:
        title = "Notification test"
        body = "SentinelFlow is connected. No security incident."
    return {"id": row.id, "lease": row.lease, "title": title, "body": body}


def acknowledge(db, channel, result, now):
    item = db.get(Delivery, result.id)
    if (
        not item
        or item.channel != channel
        or not item.lease
        or not secrets.compare_digest(item.lease, result.lease)
    ):
        raise HTTPException(409, "Expired or completed delivery")
    if (result.outcome == "accepted" and channel != "telegram") or (
        result.outcome in ("history", "submitted", "disabled") and channel != "desktop"
    ):
        raise HTTPException(422, "Unexpected delivery outcome")
    item.updated = now
    item.lease = None
    item.state = result.outcome
    if result.outcome == "retry":
        if item.attempts >= 9:
            item.state = "failed"
        else:
            item.due = now + min(300, 5 * 2 ** (item.attempts - 1))


class Poll(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pair: str | None = Field(default=None, pattern="^[0-9a-f]{16}$")


class Result(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: int
    lease: str = Field(pattern="^[a-f0-9]{32}$")
    outcome: Literal["history", "submitted", "accepted", "retry", "disabled", "failed"]


class Switch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool


def authorize(header):
    token = os.getenv("AGENT_TOKEN")
    if not token or not secrets.compare_digest(header.encode(), ("Bearer " + token).encode()):
        raise HTTPException(401, "Unauthorized")


def register(app, ops):
    @app.post("/api/delivery/{channel}/next")
    def next_message(channel: Channel, data: Poll, authorization: str = Header("")):
        authorize(authorization)
        with ops.lock, Session(ops.engine) as db, db.begin():
            return {"job": claim(db, channel, data.pair, time.time())}

    @app.post("/api/delivery/{channel}/ack")
    def ack(channel: Channel, data: Result, authorization: str = Header("")):
        authorize(authorization)
        with ops.lock, Session(ops.engine) as db, db.begin():
            acknowledge(db, channel, data, time.time())
        return {"ok": True}

    @app.get("/api/notifications")
    def status():
        now = time.time()
        info = {"dashboard_connections": app.state.dashboard_connections}
        with ops.lock, Session(ops.engine) as db:
            for cfg in db.scalars(select(AlertChannel)):
                latest = db.scalar(
                    select(Delivery).where(Delivery.channel == cfg.name).order_by(Delivery.id.desc()).limit(1)
                )
                queued = db.scalar(
                    select(func.count())
                    .select_from(Delivery)
                    .where(Delivery.channel == cfg.name, Delivery.state.in_(PENDING))
                )
                info[cfg.name] = {
                    "enabled": cfg.enabled,
                    "online": now - cfg.heartbeat < 25,
                    "paired": bool(cfg.destination),
                    "pending": queued,
                    "last": None
                    if not latest
                    else {
                        "id": latest.id,
                        "state": latest.state,
                        "ts": latest.updated,
                        "incident": latest.incident,
                        "attempts": latest.attempts,
                    },
                }
        return info

    @app.patch("/api/notifications/{channel}")
    def set_enabled(channel: Channel, data: Switch):
        with ops.lock, Session(ops.engine) as db, db.begin():
            cfg = db.get(AlertChannel, channel)
            if data.enabled and channel == "telegram" and not cfg.destination:
                raise HTTPException(409, "Pair a Telegram chat first")
            cfg.enabled = data.enabled
            if not data.enabled:
                close_pending(db, channel, time.time(), "cancelled")
        return {"enabled": data.enabled}

    @app.post("/api/notifications/{channel}/test")
    def test_delivery(channel: Channel):
        now = time.time()
        with ops.lock, Session(ops.engine) as db, db.begin():
            cfg = db.get(AlertChannel, channel)
            if not cfg.enabled or now - cfg.heartbeat >= 25:
                raise HTTPException(409, "Channel unavailable")
            if db.scalar(
                select(Delivery.id)
                .where(Delivery.channel == channel, Delivery.kind == "test", Delivery.created > now - 10)
                .limit(1)
            ):
                raise HTTPException(429, "Please wait before testing again")
            row = enqueue(db, channel, now)
            db.flush()
            return {"id": row.id}
