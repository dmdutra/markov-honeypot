import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone

import pytest

import app
from intelligence import queries, worker
from intelligence.sessions import Settings
from telemetry import storage
from telemetry.config import load_policy

ROOT = "/api/intelligence/sessions"
AUTH = ("admin", "test")


@pytest.fixture
def db(monkeypatch, tmp_path):
    path = tmp_path / "events.sqlite3"
    monkeypatch.setattr(app, "DB", path)
    monkeypatch.setitem(app.admin.config, "PASSWORD", "test")
    monkeypatch.setitem(app.api.config, "TELEMETRY", load_policy({}))
    app.initialize()
    return path


def send(path="/v1/models", agent="Client", peer="192.0.2.10", headers=None):
    return app.api.test_client().get(path, headers={"User-Agent": agent, **(headers or {})},
                                     environ_overrides={"REMOTE_ADDR": peer})


def get(suffix=""):
    response = app.admin.test_client().get(ROOT + suffix, auth=AUTH)
    assert response.status_code == 200
    return response.json


def times(db, *seconds):
    with closing(storage.connect(db)) as conn, conn:
        for event_id, second in enumerate(seconds, 1):
            iso = datetime.fromtimestamp(second, timezone.utc).isoformat()
            conn.execute("""UPDATE http_telemetry SET details=json_set(details,'$.received_at',?)
                          WHERE event_id=?""", (iso, event_id))


def test_session_explorer(db):
    send()
    send("/.env")
    send("/v1/models")
    assert get()["jobs"]["pending"] == 3
    assert worker.process(db) == 3
    inv = get()
    assert inv["total"] == inv["stats"]["active"] == inv["stats"]["flagged"] == 1
    sid = inv["sessions"][0]["id"]
    detail = get("/" + sid)
    assert detail["unique_endpoints"] == 2
    assert detail["method_distribution"] == {"GET":3}
    assert detail["status_distribution"] == {"200":2,"403":1}
    assert detail["source_ips"] == ["192.0.2.10"]
    assert detail["honeytokens"] == []
    assert detail["risk"] == 30 and detail["flagged"] == 1
    assert detail["categories"] == ["File probing","Route probing"]
    timeline = get(f"/{sid}/events")["events"]
    assert [e["evidence"]["decision"] for e in timeline] == ["created","joined","joined"]
    assert get("?min_risk=31")["total"] == 0
    assert get("?status=active&ip=192.0&ua=client&fingerprint=" +
               detail["http_fingerprints"][0])["total"] == 1
    assert get("?q=%27%20OR%201=1")["total"] == 0
    assert get("?range=15m&max_risk=30")["total"] == 1


def test_conflicting_profiles_and_missing_data(db):
    send()
    send(agent="Other")
    send(headers={"X-Extra":"anything"})
    send(headers={"Accept":"text/plain"})
    send(peer="192.0.2.11")
    send()
    send(agent="")
    send(agent="")
    worker.process(db)
    assert sorted(s["total"] for s in get()["sessions"]) == [1,1,1,1,1,1,2]


def test_pseudonymous_sessions(db):
    app.api.config["TELEMETRY"] = load_policy({
        "HEADER_POLICIES": '{"x-stable":"hmac"}', "TELEMETRY_HMAC_KEY":"x"*32})
    send(headers={"X-Stable":"alpha"})
    send(headers={"X-Stable":"bravo"})
    send(headers={"X-Stable":"alpha"}, agent="Changed")
    send(headers={"X-Stable":"alpha"}, peer="192.0.2.12")
    worker.process(db, Settings(identifiers=("x-stable",)))
    assert sorted(s["total"] for s in get()["sessions"]) == [1,1,2]
    for session in get()["sessions"]:
        text = json.dumps(get("/" + session["id"] + "/events"))
        assert "alpha" not in text and "bravo" not in text and "hmac-sha256" not in text


def test_event_time_lifecycle_and_late_arrival(db):
    for _ in range(5):
        send()
    times(db, 100, 110, 105, 130, 160)
    worker.process(db, Settings(idle=5, timeout=20, maximum=40))
    with queries.snapshot(db) as conn:
        result = queries.inventory(conn, {}, 0, 200, 1)
        assert result["total"] == 3
        sid = result["sessions"][-1]["id"]
        for now, state in [(112,"active"), (115,"idle"), (130,"closed")]:
            assert queries.detail(conn, sid, now)["state"] == state
        events = queries.timeline(conn, sid, 1)["events"]
        assert [e["event_id"] for e in events] == [1,3,2]
        assert events[1]["evidence"]["out_of_order"]
        assert queries.detail(conn, sid, 130)["duration"] == 10


def test_maximum_and_strict_threshold(db):
    for _ in range(5):
        send()
    times(db, 100, 105, 110, 115, 120)
    worker.process(db, Settings(idle=6, timeout=12, maximum=20, threshold=5))
    with queries.snapshot(db) as conn:
        assert [r["total"] for r in queries.inventory(conn, {}, 0, 200, 1)["sessions"]] == [1,4]


def test_duplicate_jobs_concurrent_workers(db):
    for _ in range(30):
        send()
    assert worker.process(db, Settings(batch=2)) == 2
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(worker.process, [db,db])) == 28
    with closing(storage.connect(db)) as conn, conn:
        conn.execute("INSERT INTO session_jobs(event_id) VALUES (1)")
    app.initialize()
    worker.process(db)
    inv = get()
    assert inv["total"] == 1 and inv["sessions"][0]["total"] == 30
    assert len(get("/"+inv["sessions"][0]["id"]+"/events?page=2")["events"]) == 5
    assert worker.process(db) == 0


def test_malformed_jobs_do_not_block(db):
    send()
    send()
    with closing(storage.connect(db)) as conn, conn:
        conn.execute("UPDATE http_telemetry SET details='bad' WHERE event_id=1")
    worker.process(db, Settings(retries=2))
    assert get()["jobs"] == {"pending":0,"failed":1}
    assert get()["total"] == 1
    with closing(storage.connect(db)) as conn:
        assert conn.execute("SELECT attempts,error FROM session_jobs").fetchone() == (2,"JSONDecodeError")


def test_access_and_escaping(db):
    send(agent="<svg onload=alert(1)>")
    worker.process(db)
    admin = app.admin.test_client()
    for url in [ROOT, ROOT+"/unknown", ROOT+"/unknown/events", "/sessions"]:
        assert admin.get(url).status_code == 401
        assert app.api.test_client().get(url).status_code == 404
    assert admin.get(ROOT+"/unknown",auth=AUTH).status_code == 404
    assert admin.get(ROOT+"?max_risk=foo", auth=AUTH).status_code == 400
    html = admin.get("/sessions", auth=AUTH).text
    assert "&lt;svg onload" in html and "<svg onload" not in html


def test_upgrade_only_queues_existing_telemetry_once(tmp_path, monkeypatch):
    path = tmp_path / "old.sqlite3"
    monkeypatch.setattr(app, "DB", path)
    with closing(storage.connect(path)) as conn, conn:
        conn.execute("""CREATE TABLE events(id INTEGER PRIMARY KEY, created TEXT DEFAULT
            CURRENT_TIMESTAMP,ip TEXT,method TEXT,path TEXT,status INTEGER,signal TEXT)""")
        storage.migrate(conn)
        conn.execute("INSERT INTO events(path) VALUES ('/legacy')")
        conn.execute("INSERT INTO events(path) VALUES ('/telemetry')")
        conn.execute("INSERT INTO http_telemetry(event_id,details) VALUES (2,'{}')")
    app.initialize()
    app.initialize()
    assert worker.process(path) == 1
    app.initialize()
    assert worker.process(path) == 0
    with queries.snapshot(path) as conn:
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 2
        assert conn.execute("SELECT event_id FROM session_events").fetchone()[0] == 2
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_instance_isolation_and_no_fingerprint(db):
    send()
    app.api.config["TELEMETRY"] = load_policy({"HONEYPOT_INSTANCE":"other"})
    send()
    send()
    with closing(storage.connect(db)) as conn, conn:
        conn.execute("""UPDATE http_telemetry SET details=json_remove(details,'$.fingerprints')
                        WHERE event_id=3""")
    worker.process(db)
    assert get()["total"] == 3


def test_ambiguous_late_request_is_not_a_bridge(db):
    for _ in range(3):
        send()
    times(db, 100, 130, 115)
    worker.process(db, Settings(idle=5, timeout=20, maximum=60))
    with queries.snapshot(db) as conn:
        rows = queries.inventory(conn, {}, 0, 200, 1)
        assert rows["total"] == 3
        event = queries.timeline(conn, rows["sessions"][1]["id"], 1)["events"][0]
        assert "Multiple compatible sessions" in event["evidence"]["reasons"]
