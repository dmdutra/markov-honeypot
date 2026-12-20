import csv
import hashlib
import hmac
import io
import json
from contextlib import closing
from unittest.mock import MagicMock

import pytest

import app
from integrations import exports, webhooks
from intelligence import worker
from telemetry import storage
from telemetry.config import load_policy

AUTH = ("admin", "synthetic")
ROOT = "/api/intelligence/"
INGEST = ROOT + "external-events"
KEY = "synthetic-" + "x" * 32
URL = "https://example.invalid/alerts"
EVENT = {
    "source": "lab",
    "external_id": "event-1",
    "category": "observation",
    "severity": "low",
    "ip": "192.0.2.4",
    "observed": "2025-01-02T14:30:00+01:00",
}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "DB", tmp_path / "synthetic.db")
    monkeypatch.setitem(app.admin.config, "PASSWORD", AUTH[1])
    monkeypatch.setitem(app.api.config, "TELEMETRY", load_policy({}))
    app.initialize()
    return app.admin.test_client()


def configure(monkeypatch):
    monkeypatch.setenv("WEBHOOK_URLS", json.dumps([URL]))
    monkeypatch.setenv("WEBHOOK_SECRET", KEY)
    return webhooks.Config.load()


def test_isolation_and_idempotent_ingest(lab, monkeypatch):
    assert lab.post(INGEST, json=EVENT).status_code == 404
    monkeypatch.setenv("EXTERNAL_INGEST_KEY", KEY)
    bearer = {"Authorization": "Bearer " + KEY}
    assert lab.post(INGEST, json=EVENT, auth=AUTH).status_code == 401
    assert lab.post(INGEST, json=EVENT).status_code == 401
    assert lab.get(INGEST, headers=bearer).status_code == 401
    assert app.api.test_client().post(INGEST, headers=bearer, json=EVENT).status_code == 404
    assert lab.post(INGEST, headers=bearer, json=EVENT).status_code == 201
    assert not lab.post(INGEST, headers=bearer, json=EVENT).json["accepted"]
    for invalid in [
        {"url": URL},
        {"category": "<bad>"},
        {"ip": "not an ip"},
        {"observed": "2026-01-01"},
        {"source": "mh_" + "a" * 48},
        {"headers": {"password": "bad"}},
    ]:
        assert lab.post(INGEST, headers=bearer, json=EVENT | invalid).status_code == 400
    result = lab.get(INGEST, auth=AUTH).json
    assert result["total"] == 1 and result["events"][0]["category"] == "observation"
    assert lab.get("/integrations", auth=AUTH).status_code == 200
    with closing(storage.connect(app.DB)) as db:
        assert KEY not in "".join(db.iterdump())
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 1


def test_formats_and_no_secrets(lab, monkeypatch):
    monkeypatch.setitem(app.api.config, "HONEYTOKEN_DECOY", True)
    api = app.api.test_client()
    value = api.get("/api/config/example").json["resource"]
    api.post(
        "/login?password=hidden",
        headers={"Authorization": "Bearer " + value, "X-Test": "hidden"},
        json={"password": "hidden"},
    )
    worker.process(app.DB)
    with closing(storage.connect(app.DB)) as db, db:
        db.execute("UPDATE threat_actors SET notes='hidden',name='hidden'")
        db.execute("INSERT INTO events(path,signal,method) VALUES ('/hidden','=1+1','BAD<TAG>')")
    for dataset in exports.DATASETS:
        results = []
        for fmt in exports.FORMATS:
            url = ROOT + "exports/" + dataset + "." + fmt
            assert lab.get(url).status_code == 401
            response = lab.get(url, auth=AUTH)
            assert response.status_code == 200
            assert response.headers["Content-Disposition"].startswith("attachment")
            assert "hidden" not in response.text and value not in response.text
            if fmt == "json":
                results.append(len(response.json))
            elif fmt == "csv":
                assert ",=1+1" not in response.text
                results.append(len(list(csv.DictReader(io.StringIO(response.text)))))
            else:
                results.append(len([json.loads(row) for row in response.text.splitlines()]))
        assert results[0] == results[1] == results[2]
        assert api.get(url).status_code == 404
    assert lab.get(ROOT + "exports/events.json?limit=1", auth=AUTH).headers["X-Next-Offset"] == "1"
    assert lab.get(ROOT + "exports/events.json?limit=5001", auth=AUTH).status_code == 400
    assert lab.get(ROOT + "exports/private.csv", auth=AUTH).status_code == 404


def test_notifications_and_signing(lab, monkeypatch):
    monkeypatch.setitem(app.api.config, "HONEYTOKEN_DECOY", True)
    config = configure(monkeypatch)
    fake = MagicMock()
    fake.return_value.getresponse.return_value.status = 200
    monkeypatch.setattr(webhooks.http.client, "HTTPSConnection", fake)
    api = app.api.test_client()
    marker = api.get("/api/config/example").json["resource"]
    api.get("/admin", headers={"X-Test": marker})
    for ip in ["192.0.2.1", "192.0.2.2"]:
        for _ in range(7):
            api.get("/admin", environ_overrides={"REMOTE_ADDR": ip})
    worker.process(app.DB)
    assert fake.call_count == 1
    fake.assert_called_with("example.invalid", None, timeout=3)
    method, path, body, headers = fake.return_value.request.call_args.args
    assert method == "POST" and path == "/alerts"
    assert marker.encode() not in body
    stamp = headers["X-Markov-Timestamp"]
    expected = hmac.new(KEY.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert headers["X-Markov-Signature"] == "sha256=" + expected
    with closing(storage.connect(app.DB)) as db:
        kinds = {row[0] for row in db.execute("SELECT kind FROM webhook_outbox")}
        assert kinds == {
            "actor.created",
            "honeytoken.activated",
            "session.high_risk",
            "behavior.matched",
        }
        assert KEY not in "".join(db.iterdump()) and URL not in "".join(db.iterdump())
        webhooks.dispatch(db, config)
        assert fake.call_count == 1


def test_offline_retry_dedup_and_rate(lab, monkeypatch):
    fake = MagicMock(side_effect=[302, TimeoutError()])
    monkeypatch.setattr(webhooks, "send", fake)
    worker.process(app.DB)
    assert not fake.called
    monkeypatch.setenv("WEBHOOK_MAX_ATTEMPTS", "2")
    config = configure(monkeypatch)
    clock = [1000]
    monkeypatch.setattr(webhooks, "time", lambda: clock[0])
    with closing(storage.connect(app.DB)) as db:
        with db:
            for _ in range(2):
                webhooks.enqueue(db, config, "session.high_risk", "one", session_id="one")
        for moment in (1000, 1001, 1006, 2000):
            clock[0] = moment
            webhooks.dispatch(db, config)
        assert fake.call_count == 2
        assert db.execute("SELECT status,attempts FROM webhook_outbox").fetchall() == [
            ("failed", 2)
        ]


@pytest.mark.parametrize(
    "bad",
    [
        "http://example.invalid",
        "https://user@host.test",
        "https://host.test/#bad",
        "https://host.test/\r\n",
        "relative",
    ],
)
def test_invalid_destinations(monkeypatch, bad):
    monkeypatch.setenv("WEBHOOK_URLS", json.dumps([bad]))
    monkeypatch.setenv("WEBHOOK_SECRET", KEY)
    with pytest.raises(ValueError):
        webhooks.Config.load()


def test_retention_opt_in_and_shared_fingerprints(lab):
    from intelligence.retention import prune

    for ip in ("192.0.2.1", "192.0.2.2"):
        app.api.test_client().get("/admin", environ_overrides={"REMOTE_ADDR": ip})
    worker.process(app.DB)
    with closing(storage.connect(app.DB)) as db, db:
        db.execute("UPDATE attack_sessions SET last_seen=0,closes_at=1 WHERE client='192.0.2.1'")
        db.execute("UPDATE events SET created='2000-01-01 00:00:00'")
    with pytest.raises(ValueError):
        prune(app.DB, 0)
    counts = prune(app.DB, 1, 1)
    assert counts["events"] == counts["sessions"] == 1
    assert prune(app.DB, 1, 1)["events"] == 0
    with closing(storage.connect(app.DB)) as db:
        assert db.execute("SELECT count(*) FROM fingerprints").fetchone()[0] > 0
        assert db.execute("SELECT DISTINCT ip FROM fingerprint_peers").fetchall() == [
            ("192.0.2.2",)
        ]
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_ingest_budget_and_key_separation(lab, monkeypatch):
    monkeypatch.setenv("EXTERNAL_INGEST_KEY", "short")
    assert lab.post(INGEST, json=EVENT).status_code == 404
    monkeypatch.setenv("EXTERNAL_INGEST_KEY", KEY)
    headers = {"Authorization": "Bearer " + KEY}
    for i in range(120):
        assert (
            lab.post(INGEST, headers=headers, json=EVENT | {"external_id": str(i)}).status_code
            == 201
        )
    assert lab.post(INGEST, headers=headers, json=EVENT).status_code == 429
    assert lab.get(ROOT + "exports/external.json", headers=headers).status_code == 401
    assert lab.get(ROOT + "exports/external.json", auth=AUTH).json[0]["source"] == "lab"
