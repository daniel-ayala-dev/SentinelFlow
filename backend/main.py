import asyncio
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

import redis
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import lab, notifications, views
from .analysis import analyze
from .investigation import case_details, timeline
from .models import Incident, MemoryEvidence, Report, Scenario, Scope, Update
from .service import Operations

logger = logging.getLogger("sentinelflow")
STREAM = "sentinelflow:reports"


def create_app(database=None, periodic=True):
    ops = Operations(database or os.getenv("DATABASE_URL", "sqlite:///sentinelflow.db"))
    url = os.getenv("REDIS_URL")
    queue = redis.Redis.from_url(url, decode_responses=True, socket_timeout=3) if url else None

    async def monitor():
        while True:
            await asyncio.sleep(10)
            try:
                await asyncio.to_thread(ops.tick)
            except Exception:
                logger.exception("Heartbeat check failed")

    def consume():
        # One ordered consumer. Entries remain pending until the DB transaction commits.
        packets = queue.xread({STREAM: "0-0"}, count=25, block=1000)
        for _, entries in packets:
            for key, data in entries:
                report = Report.model_validate_json(data["body"])
                # Never match an old queued Windows reading to current Linux memory.
                if report.memory_profile and time.time() - int(key.split("-")[0]) / 1000 > 25:
                    report.memory_profile = None
                ops.ingest([report], receipt=key)
                queue.xdel(STREAM, key)

    async def drain():
        while True:
            try:
                await asyncio.to_thread(consume)
            except Exception:
                logger.exception("Queue read failed")
                await asyncio.sleep(2)

    @asynccontextmanager
    async def lifespan(app):
        await asyncio.to_thread(ops.start)
        tasks = []
        if periodic:
            tasks.append(asyncio.create_task(monitor()))
        if queue:
            tasks.append(asyncio.create_task(drain()))
        yield
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if queue:
            queue.close()
        ops.engine.dispose()

    app = FastAPI(title="SentinelFlow", lifespan=lifespan)
    app.state.ops = ops
    app.state.dashboard_connections = 0
    notifications.register(app, ops)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver", "api"])

    @app.middleware("http")
    async def protect_lab(request: Request, call_next):
        # The dashboard is single-user, same-origin and loopback only.
        if request.method in ("PATCH", "POST", "DELETE", "PUT"):
            if request.headers.get("sec-fetch-site") == "cross-site":
                return Response(status_code=403)
            if request.url.path != "/api/ingest" and request.headers.get("x-sentinel") != "dashboard":
                return Response(status_code=403)
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/api/overview")
    def overview(scope: Scope = "lab", hours: int = 24):
        if hours not in (1, 6, 24):
            raise HTTPException(422, "Choose 1, 6 or 24 hours")
        return {
            **views.overview(ops, scope, hours),
            "ai": bool(os.getenv("OLLAMA_MODEL")),
            "queue": bool(queue),
            "database": ops.engine.dialect.name,
            "agent_enabled": bool(os.getenv("AGENT_TOKEN")),
        }

    @app.get("/api/logs")
    def logs(
        scope: Scope = "lab",
        q: str = Query("", max_length=120),
        kind: str = "",
        host: str = "",
        before: int = 0,
        hours: int = Query(24, ge=1, le=168),
    ):
        return views.logs(ops, scope, q, kind, before, host, hours)

    @app.get("/api/hosts/{name}")
    def history(name: str, scope: Scope = "lab"):
        return views.host_history(ops, scope, name)

    @app.get("/api/live")
    async def stream(request: Request):
        async def changes():
            app.state.dashboard_connections += 1
            try:
                last = -1
                while not await request.is_disconnected():
                    if last != ops.revision:
                        last = ops.revision
                        yield f"data: {last}\n\n"
                    await asyncio.sleep(0.5)
            finally:
                app.state.dashboard_connections -= 1

        return StreamingResponse(
            changes(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"}
        )

    @app.get("/api/investigations/{incident_id}")
    def investigation(incident_id: int):
        with ops.lock, Session(ops.engine) as db:
            row = db.get(Incident, incident_id)
            if not row or row.scope != "agents" or row.host != "local-host":
                raise HTTPException(404)
            return case_details(db, row, time.time())

    @app.get("/api/programs")
    def program(app: str = Query(pattern=r"^[a-zA-Z0-9_().+ -]{1,72}$")):
        with ops.lock, Session(ops.engine) as db:
            return timeline(db, None, time.time(), app.lower())

    @app.post("/api/ingest", status_code=202)
    def ingest(report: Report, authorization: Annotated[str, Header()] = ""):
        token = os.getenv("AGENT_TOKEN")
        if not token or not secrets.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "Agent ingestion disabled or invalid token")
        if queue:
            try:
                return {"queued": queue.xadd(STREAM, {"body": report.model_dump_json()})}
            except redis.RedisError:
                raise HTTPException(503, "Stream unavailable")
        return ops.ingest([report])

    @app.post("/api/simulations/{scenario}")
    def simulate(scenario: Scenario):
        return ops.ingest(lab.simulation(scenario), "lab", scenario)

    @app.patch("/api/incidents/{incident_id}")
    def change(incident_id: int, update: Update):
        if not update.status and not update.note.strip():
            raise HTTPException(422, "Add a note or choose a status")
        result = ops.change(incident_id, update)
        if result is None:
            raise HTTPException(404)
        return result

    @app.post("/api/analysis")
    def analysis(scope: Scope = "lab", incident_id: int | None = None):
        statement = select(Incident).where(Incident.scope == scope)
        statement = (
            statement.where(Incident.id == incident_id)
            if incident_id
            else statement.where(Incident.status != "Resolved")
        )
        with ops.lock, Session(ops.engine) as db:
            rows = list(db.scalars(statement))
            findings = []
            for row in rows:
                if scope != "agents" or row.kind != "memory" or row.host != "local-host":
                    continue
                if saved := db.get(MemoryEvidence, row.id):
                    data, label = saved.details, "Last profiled alert"
                elif row.status != "Resolved" and (live := ops.live_memory(time.time())):
                    data, label = live, "Current reading"
                else:
                    continue
                findings.append(
                    f"#{row.id} · {label} · {data['percent']:g}% RAM\n"
                    + data["summary"]
                    + " "
                    + " ".join(data["steps"])
                )
        result = analyze(rows)
        # Process names and RAM details stay out of the model prompt.
        if findings:
            result["text"] += "\n\nLocal memory findings\n" + "\n\n".join(findings)
        return result

    @app.get("/api/health")
    def health():
        return {"ok": True, "revision": ops.revision}

    @app.get("/metrics")
    def metrics():
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    folder = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    if folder.is_dir():
        app.mount("/", StaticFiles(directory=folder, html=True), name="dashboard")
    return app


app = create_app()
