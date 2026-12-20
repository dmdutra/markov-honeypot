import json

import app
from intelligence import fingerprints, worker
from telemetry.config import load_policy
from telemetry.headers import digest, inspect_headers

ROOT = "/api/intelligence/fingerprints/technical"
AUTH = ("admin", "synthetic")


def signature_map(pairs):
    policy = load_policy(
        {
            "HEADER_POLICIES": '{"x-lab":"keep","x-trace-id":"keep","x-key":"hmac"}',
            "TELEMETRY_HMAC_KEY": "k" * 32,
        }
    )
    data = inspect_headers(pairs, "HTTP/1.1", policy)
    data["protocol"] = "HTTP/1.1"
    return {
        k: (digest(d), public)
        for k, d, public in fingerprints.signatures(
            data, {"x-lab", "x-trace-id", "x-key", "authorization"}
        )
    }


def test_canonical_features():
    pairs = [
        ("User-Agent", "Sample/2.3.1"),
        ("Accept", "TEXT/HTML"),
        ("X-Lab", "Lab"),
        ("X-Trace-ID", "one"),
        ("Content-Length", "16"),
        ("Authorization", "hidden"),
        ("X-Key", "secret"),
    ]
    a = signature_map(pairs)
    assert set(a) == set(fingerprints.KINDS)
    assert a == signature_map(reversed(pairs))
    pairs[0:2] = [("user-agent", "sample/2.9.3"), ("accept", " text/html  ")]
    pairs[3:5] = [("X-Trace-ID", "two"), ("Content-Length", "20")]
    assert a == signature_map(pairs)
    assert all(s not in json.dumps(a) for s in ["hidden", "secret", "hmac-sha256:"])
    pairs[-1] = ("X-Key", "changed")
    b = signature_map(pairs)
    assert a["custom"] != b["custom"] and a["http_client"] == b["http_client"]
    assert signature_map([]) == {}


def test_registry(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "DB", tmp_path / "events.db")
    monkeypatch.setitem(app.admin.config, "PASSWORD", AUTH[1])
    monkeypatch.setitem(
        app.api.config, "TELEMETRY", load_policy({"HEADER_POLICIES": '{"x-lab":"keep"}'})
    )
    monkeypatch.setenv("CUSTOM_FINGERPRINT_HEADERS", "x-lab")
    app.initialize()
    admin = app.admin.test_client()
    assert admin.get(ROOT).status_code == 401
    for ip in ["192.0.2.1", "192.0.2.2"]:
        app.api.test_client().get(
            "/admin",
            headers={"X-Lab": "<tag>", "User-Agent": "Client/1.1"},
            environ_overrides={"REMOTE_ADDR": ip},
        )
    worker.process(app.DB)
    app.initialize()
    worker.process(app.DB)
    page = admin.get(ROOT, auth=AUTH).json
    assert page["total"] == 4
    assert admin.get("/fingerprints/technical", auth=AUTH).status_code == 200
    for row in page["items"]:
        assert row["observations"] == row["sessions"] == 2
        item = admin.get(ROOT + "/" + row["id"], auth=AUTH).json
        assert sorted(item["source_ips"]) == ["192.0.2.1", "192.0.2.2"]
        assert len({s["actor_id"] for s in item["sessions"]}) == 2
    assert admin.get(ROOT + "?status=custom", auth=AUTH).json["total"] == 1
    assert admin.get(ROOT + "/unknown", auth=AUTH).status_code == 404


def test_backfill_and_similarity(tmp_path, monkeypatch):
    from contextlib import closing

    from telemetry.storage import connect

    monkeypatch.setattr(app, "DB", tmp_path / "upgrade.db")
    monkeypatch.setitem(app.admin.config, "PASSWORD", AUTH[1])
    monkeypatch.setitem(app.api.config, "TELEMETRY", load_policy({}))
    app.initialize()
    for version in ("1.0", "2.0"):
        app.api.test_client().get("/admin", headers={"User-Agent": "Example/" + version})
    worker.process(app.DB)
    with closing(connect(app.DB)) as db, db:
        db.execute("DELETE FROM fingerprints")
        db.execute("DELETE FROM intelligence_migrations WHERE name='technical-v1'")
    app.initialize()
    app.initialize()
    worker.process(app.DB)
    client = app.admin.test_client()
    rows = client.get(ROOT + "?status=user_agent", auth=AUTH).json["items"]
    assert len(rows) == 2 and all(r["observations"] == 1 for r in rows)
    detail = client.get(ROOT + "/" + rows[0]["id"], auth=AUTH).json
    assert detail["similar"][0]["id"] == rows[1]["id"]
    assert client.get("/api/intelligence/detections", auth=AUTH).json["total"] == 2
