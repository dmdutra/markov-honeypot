import hashlib
import hmac
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

import app
from telemetry import storage
from telemetry.config import load_policy
from telemetry.headers import client_ip, inspect_headers
from telemetry.redaction import MASK


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.sqlite3"
    monkeypatch.setattr(app, "DB", path)
    monkeypatch.setitem(app.admin.config, "PASSWORD", "test")
    monkeypatch.setitem(app.api.config, "TELEMETRY", load_policy({}))
    monkeypatch.setitem(app.api.config, "MAX_CONTENT_LENGTH", 65536)
    app.initialize()
    return path


def policy(**env):
    config = load_policy(env)
    app.api.config.update(TELEMETRY=config, MAX_CONTENT_LENGTH=config.request_bytes)
    return config


def detail(event_id=1):
    response = app.admin.test_client().get(
        f"/api/intelligence/events/{event_id}", auth=("admin", "test"))
    assert response.status_code == 200
    return response.json


def test_capture_and_redaction(db):
    policy(QUERY_KEEP_FIELDS="page,password", HONEYPOT_INSTANCE="lab")
    response = app.api.test_client().post(
        "/v1//items/123?page=1&page=2&password=hidden1&other=hidden2",
        headers={"User-Agent": "Test Agent", "X-Custom": "hidden3",
                 "Authorization": "Bearer hidden4", "X-API-Key": "hidden5",
                 "Referer": "https://u:hidden6@example.org/path?token=hidden7",
                 "X-Forwarded-For": "192.0.2.5"},
        json={"password": "hidden8"},
    )
    event = detail()
    t = event["telemetry"]
    assert event["created"] and event["ip"] == t["client_ip"] == "127.0.0.1"
    assert t["instance"] == "lab" and t["protocol"] == "HTTP/1.1"
    assert t["normalized_path"] == "/v1/items/:id"
    assert t["duration_ms"] >= 0 and t["response_bytes"] == len(response.data)
    assert t["request_bytes"] > 0 and "body" not in t
    assert t["user_agent"] == "Test Agent" and t["host"] == "localhost"
    assert t["header_count"] == len(t["header_names"])
    assert "x-custom" in t["custom_headers"] and "user-agent" in t["standard_headers"]
    assert t["headers"]["referer"] == ["https://example.org"]
    assert t["headers"]["x-custom"] == [MASK]
    assert t["query"] == {"page": ["1","2"], "password": [MASK], "other": [MASK]}
    with closing(storage.connect(db)) as conn:
        assert "hidden" not in "".join(conn.iterdump())


def test_policies_and_body(db):
    rules = {"X-Label":"keep", "Authorization":"keep", "Cookie":"keep",
             "X-Api-Key":"keep", "X-Device":"hmac", "X-Discard":"drop", "Host":"redact"}
    key = "z" * 32
    policy(HEADER_POLICIES=json.dumps(rules), TELEMETRY_HMAC_KEY=key,
           BODY_KEEP_FIELDS="count,password,object")
    client = app.api.test_client()
    client.set_cookie("session", "hidden")
    client.post("/api/login", headers={"X-Label":"blue", "X-Device":"hidden",
                "X-Discard":"hidden", "Authorization":"hidden", "X-Api-Key":"hidden"},
                json={"count":3, "password":"hidden", "object":{"key":"hidden"}})
    data = detail()["telemetry"]
    assert data["body"] == {"count":"3"}
    assert "hidden" not in json.dumps(data) and key not in json.dumps(data)
    assert data["host"] == MASK and "x-discard" not in data["header_names"]
    assert data["headers"]["x-label"] == ["blue"]
    expected = hmac.new(key.encode(), b"x-device\0hidden", hashlib.sha256).hexdigest()
    assert data["headers"]["x-device"] == ["hmac-sha256:" + expected]
    with pytest.raises(ValueError):
        load_policy({"HEADER_POLICIES":json.dumps(rules)})


def test_proxy_chain(db):
    config = policy(TRUSTED_PROXIES="192.0.2.0/24,2001:db8::/32")
    peer = "192.0.2.42"
    app.api.test_client().get("/", headers={"X-Forwarded-For":"203.0.113.3, 198.51.100.2, 2001:db8::1"},
                              environ_overrides={"REMOTE_ADDR":peer})
    event = detail()
    assert event["ip"] == peer and event["telemetry"]["client_ip"] == "198.51.100.2"
    page = app.admin.test_client().get("/?q=198.51.100.2", auth=("admin", "test"))
    assert b"<td>198.51.100.2</td>" in page.data
    assert b"<td>192.0.2.42</td>" not in page.data
    assert client_ip(peer, "malformed", config.proxies) == peer
    assert client_ip("203.0.113.5", peer, config.proxies) == "203.0.113.5"
    with pytest.raises(ValueError):
        load_policy({"TRUSTED_PROXIES":"0.0.0.0/0"})


def test_fingerprint():
    config = load_policy({"FINGERPRINT_HEADERS":"accept,content-length,x-request-id,x-label",
                          "HEADER_POLICIES":'{"X-Label":"keep","X-Request-ID":"keep"}'})
    def inspect(rows):
        return inspect_headers(rows, "HTTP/1.1", config)
    rows = [("Accept","text/plain"),("accept","text/html"),("X-Label","Blue"),
            ("Content-Length","12"),("X-Request-ID","abc")]
    first = inspect(rows)
    assert first["headers"]["accept"] == ["text/plain","text/html"]
    rows[-2:] = [("Content-Length","7"),("X-Request-Id","def")]
    assert first["fingerprints"] == inspect(reversed(rows))["fingerprints"]
    rows[2] = ("X-Label","green")
    assert first["fingerprints"]["http"] != inspect(rows)["fingerprints"]["http"]
    assert inspect([])["fingerprints"]["features"] == []


def test_limits_and_indicators(db):
    client = app.api.test_client()
    policy(HEADER_MAX_BYTES="64")
    assert client.get("/", headers={"X-Custom":"a"*100}).status_code == 431
    assert detail()["telemetry"]["truncated"]
    policy(REQUEST_MAX_BYTES="10")
    assert client.post("/api/login", data=b"x"*11).status_code == 413
    assert detail(2)["telemetry"]["request_bytes"] == 11
    assert client.get("/?p=" + "a"*15).status_code == 414
    policy(EVENT_MAX_BYTES="4096")
    client.get("/.env", query_string={"x"+str(i):"a" for i in range(500)})
    event = detail(4)
    assert len(json.dumps(event)) < 4096 and event["telemetry"]["truncated"]
    assert event["telemetry"]["indicators"] == ["File probing","Route probing"]


def test_migration_and_isolation(db):
    legacy = db.parent / "legacy.sqlite3"
    app.DB = legacy
    with closing(sqlite3.connect(legacy)) as conn, conn:
        conn.execute("""CREATE TABLE events(id INTEGER PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP,
                        ip TEXT, method TEXT, path TEXT, status INTEGER, signal TEXT)""")
        conn.execute("INSERT INTO events(path,status) VALUES ('/original',200)")
    app.initialize()
    app.initialize()
    assert detail()["path"] == "/original" and detail()["telemetry"] is None
    url = "/api/intelligence/events/1"
    assert app.admin.test_client().get(url).status_code == 401
    assert app.api.test_client().get(url).status_code == 404
    with closing(storage.connect(legacy)) as conn:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        conn.execute("DELETE FROM events WHERE id=2")
        assert conn.execute("SELECT count(*) FROM http_telemetry").fetchone()[0] == 0


def test_untrusted_content(db):
    app.api.test_client().get("/<script>", headers={"User-Agent":"<img src=x onerror=alert(1)>"})
    admin = app.admin.test_client()
    html = admin.get("/", auth=("admin","test")).text
    assert "&lt;script&gt;" in html and "onerror=" not in html
    assert detail()["telemetry"]["user_agent"].startswith("<img")
    assert "data-event=" not in admin.get("/", query_string={"q":"' OR 1=1 --"},
                                          auth=("admin","test")).text


def test_concurrency(db):
    def send(i):
        return app.api.test_client().get(f"/item/{i}").status_code
    with ThreadPoolExecutor(max_workers=6) as pool:
        assert list(pool.map(send, range(30))) == [404]*30
    with closing(storage.connect(db)) as conn:
        assert conn.execute("""SELECT count(*) FROM events e JOIN http_telemetry t
                               ON e.id=t.event_id""").fetchone()[0] == 30


def test_event_list(db):
    api = app.api.test_client()
    api.get("/.env")
    api.get("/.git/config")
    api.get("/unknown")
    admin = app.admin.test_client()
    url = "/api/intelligence/events"
    assert admin.get(url).status_code == 401
    result = admin.get(url + "?range=15m&sort=oldest&filter=alerts&status=403",
                       auth=("admin","test")).json
    assert result["period"] == "15m" and result["total"] == 2
    assert [row["id"] for row in result["events"]] == [1, 2]
    assert "telemetry" not in result["events"][0]


def test_busy_writer_and_atomic_rollback(db, monkeypatch):
    from threading import Event

    waiting = Event()
    connect = storage.connect

    def observed_connect(path):
        connection = connect(path)
        connection.set_trace_callback(
            lambda sql: waiting.set() if sql.startswith("INSERT INTO events") else None
        )
        return connection

    monkeypatch.setattr(storage, "connect", observed_connect)
    with closing(connect(db)) as writer, ThreadPoolExecutor(max_workers=1) as pool:
        writer.execute("BEGIN IMMEDIATE")
        try:
            task = pool.submit(app.api.test_client().get, "/v1/models")
            assert waiting.wait(2)
            assert not task.done()
        finally:
            writer.rollback()
        assert task.result(timeout=3).status_code == 200
        assert detail()["telemetry"]["version"] == 1
        writer.execute("""CREATE TRIGGER fail_detail BEFORE INSERT ON http_telemetry
                           BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END""")
        assert app.api.test_client().get("/v1/models").status_code == 200
        assert writer.execute("SELECT count(*) FROM events").fetchone()[0] == 1


def test_ingress_inspection_without_proxy_trust(db):
    headers = {
        "user-agent": "ExampleBot/1.0 (+https://example.org/docs?token=hidden)",
        "x-forwarded-for": "198.51.100.4, 192.0.2.8",
        "x-forwarded-host": "api.example.org",
        "x-forwarded-port": "443",
        "x-forwarded-proto": "https",
        "x-forwarded-server": "traefik-123",
        "x-real-ip": "198.51.100.4",
    }
    policy(HEADER_POLICIES=json.dumps(dict.fromkeys(headers, "keep")))
    app.api.test_client().get("/", headers={**headers, "Authorization": "Bearer hidden"})
    telemetry = detail()["telemetry"]
    assert telemetry["client_ip"] == "127.0.0.1"
    assert telemetry["headers"]["authorization"] == [MASK]
    headers["user-agent"] = "ExampleBot/1.0 (+example.org)"
    for name, value in headers.items():
        assert telemetry["headers"][name] == [value]
    assert "hidden" not in json.dumps(telemetry)


@pytest.mark.parametrize("peer,real,expected", [
    ("192.0.2.1", "198.51.100.7", "198.51.100.7"),
    ("192.0.2.1", "2001:db8::7", "2001:db8::7"),
    ("192.0.2.1", "invalid", "203.0.113.4"),
    ("192.0.2.1", "198.51.100.7, 198.51.100.8", "203.0.113.4"),
    ("192.0.2.2", "198.51.100.7", "192.0.2.2"),
])
def test_real_ip_overview(db, peer, real, expected):
    policy(TRUSTED_PROXIES="192.0.2.1/32", PREFER_REAL_IP="1")
    app.api.test_client().get("/", headers={
        "X-Real-IP": real, "X-Forwarded-For": "203.0.113.4",
    }, environ_overrides={"REMOTE_ADDR": peer})
    event = detail()
    assert event["ip"] == peer
    assert event["telemetry"]["client_ip"] == expected
    page = app.admin.test_client().get("/", auth=("admin", "test"))
    assert f"<td>{expected}</td>".encode() in page.data


def test_wildcard_capture(db):
    policy(HEADER_POLICIES='{"X-Internal":"drop","*":"keep","x-device":"redact"}')
    app.api.test_client().get("/", headers={
        "X-New": "example", "X-Internal": "private", "X-Device": "device",
        "Authorization": "Basic hidden", "X-Api-Key": "hidden",
        "X-Other": "Bearer hidden", "User-Agent": "Test Agent",
    })
    headers = detail()["telemetry"]["headers"]
    assert headers["x-new"] == ["example"]
    assert headers["user-agent"] == ["Test Agent"]
    assert "x-internal" not in headers
    for name in ("x-device", "authorization", "x-api-key", "x-other"):
        assert headers[name] == [MASK]


@pytest.mark.parametrize("action", ["redact", "drop", "hmac"])
def test_wildcard_override(action):
    config = load_policy({"HEADER_POLICIES": json.dumps({"*": action, "Accept": "keep"}),
                          "TELEMETRY_HMAC_KEY": "a" * 32})
    headers = inspect_headers([("Accept", "*/*"), ("User-Agent", "Test Agent")],
                              "HTTP/1.1", config)["headers"]
    assert headers["accept"] == ["*/*"]
    if action == "drop":
        assert "user-agent" not in headers
    elif action == "redact":
        assert headers["user-agent"] == [MASK]
    else:
        assert headers["user-agent"][0].startswith("hmac-sha256:")


@pytest.mark.parametrize("rules", ['{"x-*":"keep"}', '{"*":"invalid"}', '{"*":"hmac"}'])
def test_invalid_wildcard_policy(rules):
    with pytest.raises(ValueError):
        load_policy({"HEADER_POLICIES": rules})
