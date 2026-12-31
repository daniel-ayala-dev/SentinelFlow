import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

import telegram_local
import windows_notifications as worker
from backend.main import create_app
from backend.models import Delivery
from backend.notifications import MAX_AGE, claim

UI = {"X-Sentinel": "dashboard"}
HEAD = {**UI, "Authorization": "Bearer test-only"}
PAIR = "abcdef1234567890"
PATH = "/api/notifications"
ATTEMPT = "/api/delivery/"


@pytest.fixture
def server(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_TOKEN", "test-only")
    monkeypatch.delenv("REDIS_URL", raising=False)
    url = "sqlite:///" + (tmp_path / "notify.db").as_posix()
    with TestClient(create_app(url, periodic=False)) as c:
        yield c


def poll(c, channel="desktop", pair=PAIR):
    resp = c.post(
        ATTEMPT + channel + "/next", headers=HEAD, json={"pair": pair if channel == "telegram" else None}
    )
    assert resp.status_code == 200
    return resp.json()["job"]


def ack(c, channel, item, outcome):
    return c.post(
        ATTEMPT + channel + "/ack",
        headers=HEAD,
        json={"outcome": outcome, "id": item["id"], "lease": item["lease"]},
    )


def enable(c):
    assert not poll(c, "telegram")
    assert c.patch(PATH + "/telegram", headers=UI, json={"enabled": True}).status_code == 200


def decoy(c, n):
    at = int(time.time() * 1000)
    r = c.post(
        "/api/ingest",
        headers=HEAD,
        json={
            "kind": "investigation",
            "host": "local-host",
            "platform": "Windows",
            "investigation": {
                "state": "armed",
                "policy": "enabled",
                "checked": at,
                "dropped": 0,
                "events": [{"at": at, "record": n, "app": "sensitive.exe", "target": "passwords"}],
            },
        },
    )
    assert r.status_code == 202
    return r.json()["incidents"][0]


def test_background_delivery_without_browser_and_redaction(server):
    enable(server)
    ids = [decoy(server, i) for i in (1, 2)]
    assert ids[0] == ids[1]
    state = server.get(PATH).json()
    assert state["dashboard_connections"] == 0
    assert state["desktop"]["pending"] == state["telegram"]["pending"] == 1
    mobile = poll(server, "telegram")
    desktop = poll(server)
    assert mobile["title"] == desktop["title"] == "High | #" + str(ids[0])
    assert mobile["body"] == "Decoy file read"
    rendered = json.dumps([state, mobile, desktop])
    assert not any(s in rendered for s in ("sensitive.exe", "passwords", "local-host", PAIR))
    assert not poll(server, "telegram")
    assert ack(server, "telegram", mobile, "accepted").status_code == 200
    assert ack(server, "desktop", desktop, "history").status_code == 200
    assert ack(server, "desktop", desktop, "history").status_code == 409
    assert server.get(PATH).json()["telegram"]["last"]["state"] == "accepted"


def test_authentication_and_simulations(server):
    assert server.post(ATTEMPT + "desktop/next", headers=UI, json={}).status_code == 401
    assert server.post(PATH + "/desktop/test").status_code == 403
    assert server.patch(PATH + "/telegram", headers=UI, json={"enabled": True}).status_code == 409
    enable(server)
    assert server.post("/api/simulations/auth", headers=UI).status_code == 200
    assert not poll(server)
    assert not poll(server, "telegram")


def test_disabled_or_changed_recipient_cancels_backlog(server):
    enable(server)
    decoy(server, 1)
    server.patch(PATH + "/desktop", headers=UI, json={"enabled": False})
    assert not poll(server)
    assert not poll(server, "telegram", "0" * 16)
    status = server.get(PATH).json()
    for name in ("desktop", "telegram"):
        assert not status[name]["enabled"]
        assert status[name]["last"]["state"] == "cancelled"


def test_channel_retries_and_lease_recovery(server):
    enable(server)
    decoy(server, 7)
    first = poll(server)
    assert ack(server, "desktop", first, "retry").status_code == 200
    assert not poll(server)
    assert poll(server, "telegram")
    with Session(server.app.state.ops.engine) as db, db.begin():
        now = time.time()
        job = claim(db, "desktop", None, now + 12)
        assert job["id"] == first["id"] and job["lease"] != first["lease"]
        assert not claim(db, "desktop", None, now + 13)
        assert claim(db, "desktop", None, now + 60)["id"] == first["id"]
        assert not claim(db, "desktop", None, now + MAX_AGE + 90)
        assert db.get(Delivery, job["id"]).state == "expired"


def test_delivery_probe_no_fake_incidents(server):
    assert not poll(server)
    before = server.get("/api/overview?scope=agents").json()["incidents"]
    assert server.post(PATH + "/desktop/test", headers=UI).status_code == 200
    assert server.post(PATH + "/desktop/test", headers=UI).status_code == 429
    job = poll(server)
    assert "test" in job["title"]
    assert ack(server, "desktop", job, "accepted").status_code == 422
    assert ack(server, "desktop", job, "history").status_code == 200
    assert before == server.get("/api/overview?scope=agents").json()["incidents"]


def test_only_verified_private_chat():
    msg = {
        "text": "/start example",
        "from": {"id": 19, "is_bot": False},
        "chat": {"id": 19, "type": "private"},
    }
    assert telegram_local.paired_chat([{"message": msg}], "example") == 19
    assert not telegram_local.paired_chat([{"message": msg}], "different")
    assert not telegram_local.paired_chat(
        [{"message": {**msg, "chat": {"id": 19, "type": "group"}}}], "example"
    )

    def api(request):
        assert request.url.host == "api.telegram.org"
        assert "Authorization" not in request.headers
        assert json.loads(request.content) == {"text": "Test", "protect_content": True, "chat_id": 19}
        return httpx.Response(200, json={"ok": True, "result": {"chat": {"id": 19}, "message_id": 12}})

    with httpx.Client(transport=httpx.MockTransport(api)) as client:
        telegram_local.send(client, "12345678:" + "x" * 35, 19, "Test")


def test_worker_fails_closed_for_replaced_pair(monkeypatch):
    monkeypatch.setattr(worker, "pairing", lambda: "f" * 16)
    assert worker.dispatch("telegram", {"title": "test", "body": "test"}, PAIR) == "failed"
