import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from time import time

import pytest

import app
from intelligence import honeytokens as tokens
from telemetry.config import load_policy

ROOT = "/api/intelligence/honeytokens"
AUTH = ("admin", "synthetic")


@pytest.fixture
def lab(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "DB", tmp_path / "lab.sqlite3")
    monkeypatch.setitem(app.admin.config, "PASSWORD", AUTH[1])
    monkeypatch.setitem(app.api.config, "HONEYTOKEN_DECOY", False)
    monkeypatch.setitem(app.api.config, "TELEMETRY", load_policy({}))
    app.initialize()
    return app.api.test_client()


def get(suffix=""):
    response = app.admin.test_client().get(ROOT + suffix, auth=AUTH)
    assert response.status_code == 200
    return response.json


def post(path, data, status=200):
    response = app.admin.test_client().post(ROOT + path, auth=AUTH, json=data,
                                           headers={"X-CSRF-Token": get()["csrf"]})
    assert response.status_code == status
    return response.json


def create(kind="api_key"):
    return post("", {"kind":kind,"label":"lab"}, 201)


def expose(token, **extra):
    post("/"+token["id"]+"/expose", {"location":"/lab/example", **extra})


def dump():
    with closing(sqlite3.connect(app.DB)) as db:
        return "\n".join(db.iterdump())


@pytest.mark.parametrize("kind", list(tokens.TYPES))
def test_lifecycle_and_non_disclosure(lab, kind):
    token = create(kind)
    value = token["value"]
    path = "/" + token["id"]
    assert get(path)["state"] == "created"
    assert value != create(kind)["value"]
    if kind == "canary_url":
        assert value.startswith("/canary/mh_")
    lab.get("/", headers={"Authorization":"Bearer " + value})
    assert not get(path)["activations"]
    expose(token)
    assert get(path)["state"] == "exposed"
    assert lab.post("/api/login",json={"token":value}).status_code == 401
    assert get(path)["state"] == "triggered"
    post(path+"/revoke", {})
    lab.get("/?token=" + value)
    assert get(path)["state"] == "revoked"
    assert get(path)["activations"] == 1
    post(path+"/expose", {"location":"lab"},409)
    assert value.split("/")[-1] not in dump()
    assert "digest" not in get(path) and "value" not in get(path)


def test_multiple_channels_and_sessions(lab):
    token = create()
    expose(token)
    value = token["value"]
    path = "/" + token["id"]
    app.api.config["TELEMETRY"] = load_policy({
        "QUERY_KEEP_FIELDS":"test", "BODY_KEEP_FIELDS":"test",
        "HEADER_POLICIES":'{"x-lab":"keep"}'})
    lab.post("/canary/" + value, query_string={"test":value}, headers={
        "Authorization":"Bearer " + value, "X-Lab":value,
        "Referer":"https://" + value + ".example.org/path", value:"test"},
        json={"test":value, "more":[value]})
    assert get(path)["activations"] == 1
    event = get(path+"/events")["events"][0]
    assert event["channels"] == ["body","header","path","query"]
    assert value not in dump().lower()
    app.worker.process(app.DB)
    detail = get(path)
    assert len(detail["sessions"]) == 1
    assert detail["first_activation"] == detail["last_activation"]
    assert value not in dump().lower()
    assert app.storage.get_event(app.DB,1)["signal"] == tokens.ALERT


def test_decoy_cross_ip_and_original_session(lab):
    assert lab.get(tokens.DECOY).status_code == 404
    app.api.config["HONEYTOKEN_DECOY"] = True
    assert lab.head(tokens.DECOY).status_code == 404
    result = lab.get(tokens.DECOY)
    assert result.headers["Cache-Control"] == "no-store"
    value = result.json["resource"]
    assert get()["stats"]["triggered"] == 0
    lab.get("/", headers={"X-Test":value,"User-Agent":"changed"})
    for _ in range(2):
        lab.post("/", data={"config":value}, environ_overrides={"REMOTE_ADDR":"192.0.2.42"})
    app.worker.process(app.DB)
    row = get()["tokens"][0]
    path = "/" + row["id"]
    assert row["origin_session"] and row["origin_event"] == 3
    assert get(path)["activations"] == 3
    events = get(path+"/events")["events"]
    assert events[0]["session_id"] == events[1]["session_id"] != row["origin_session"]
    assert events[2]["session_id"] == row["origin_session"]
    for sid in get(path)["sessions"]:
        response = app.admin.test_client().get("/api/intelligence/sessions/" + sid, auth=AUTH)
        assert response.json["honeytokens"] == [row["id"]]
    assert value not in dump()


def test_expiry_and_concurrent_reuse(lab):
    token = create()
    expose(token)
    path = "/" + token["id"]
    def send(_):
        return app.api.test_client().get("/",headers={"X-Value":token["value"]}).status_code
    with ThreadPoolExecutor(max_workers=5) as pool:
        assert list(pool.map(send,range(12))) == [200]*12
    assert get(path)["activations"] == 12
    with closing(app.storage.connect(app.DB)) as db, db:
        db.execute("UPDATE honeytokens SET expires=?", (time()-1,))
    send(0)
    assert get(path)["state"] == "expired" and get(path)["activations"] == 12
    post(path+"/revoke",{},409)


def test_auth_csrf_and_validation(lab):
    admin = app.admin.test_client()
    assert admin.get("/honeytokens").status_code == 401
    assert admin.get(ROOT).status_code == 401
    assert admin.post(ROOT,json={}).status_code == 401
    assert admin.post(ROOT,auth=AUTH,json={}).status_code == 403
    assert lab.get(ROOT).status_code == 404
    assert lab.post(ROOT,json={"kind":"api_key"}).status_code == 404
    assert admin.get("/honeytokens",auth=AUTH).status_code == 200
    for data in [{"kind":"invalid"},{"kind":[]},{"kind":"api_key","ttl":0},
                 {"kind":"custom","label":"<script>"},{"kind":"api_key","ttl":True}]:
        post("", data,400)
    token = create("canary_url")
    path = "/"+token["id"]
    for location in ["//outside.example", "https://outside.example", token["value"]]:
        post(path+"/expose", {"location":location},400)
    post(path+"/expose", {"location":"test","session_id":"bogus"},400)
    assert get(path)["state"] == "created"


def test_multiple_tokens_and_rollback(lab):
    a, b = create(), create()
    expose(a)
    expose(b)
    lab.post("/", data=json.dumps({"nested":[a["value"],b["value"]]}), content_type="application/json")
    assert get()["stats"]["activations"] == 2
    with closing(app.storage.connect(app.DB)) as db, db:
        db.execute("""CREATE TRIGGER fail BEFORE INSERT ON http_telemetry
                      BEGIN SELECT RAISE(ABORT, 'synthetic error'); END""")
    lab.get("/",headers={"X-Value":a["value"]})
    assert get()["stats"]["activations"] == 2
    app.api.config["HONEYTOKEN_DECOY"] = True
    response = lab.get(tokens.DECOY)
    assert response.status_code == 503 and b"mh_" not in response.data


def test_fixture_budget_and_pagination(lab):
    app.api.config["HONEYTOKEN_DECOY"] = True
    for _ in range(60):
        assert lab.get(tokens.DECOY).status_code == 200
    response = lab.get(tokens.DECOY)
    assert response.status_code == 429 and b"mh_" not in response.data
    assert get()["stats"] == {"generated":60,"exposed":60,"triggered":0,"activations":0}
    assert len(get("?page=3&kind=config_value&status=exposed")["tokens"]) == 10
    assert get("?q=%27%20OR%201=1")["total"] == 0


def test_manual_session_binding_and_explicit_canary(lab):
    lab.get("/v1/models")
    app.worker.process(app.DB)
    sid = app.admin.test_client().get("/api/intelligence/sessions", auth=AUTH).json["sessions"][0]["id"]
    token = create("canary_url")
    expose(token, session_id=sid)
    response = lab.get(token["value"], headers={"User-Agent":"Changed agent"})
    assert response.status_code == 404
    app.worker.process(app.DB)
    event = get("/" + token["id"] + "/events")["events"][0]
    assert event["channels"] == ["path"] and event["session_id"] == sid
    assert token["value"] not in dump()
    assert lab.get("/canary/mh_"+"a"*48).status_code == 404
    assert not app.storage.get_event(app.DB,3)["signal"]
