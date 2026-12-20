import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

import app
from intelligence import analysis, behavioral, detection, queries, worker
from telemetry import storage
from telemetry.config import load_policy

AUTH = ("admin", "synthetic")
BASE = "/api/intelligence/"


def sample(paths, gaps, codes=None, token=False):
    at = 0
    events = []
    for i, path in enumerate(paths):
        if i:
            at += gaps[(i - 1) % len(gaps)]
        events.append(
            {
                "endpoint": path,
                "at": at,
                "method": "GET",
                "status": codes[i] if codes else 200,
                "token": "demo" if token and i == len(paths) - 1 else None,
            }
        )
    return events


EXPLORE = [
    "/docs",
    "/users",
    "/admin",
    "/login",
    "/config",
    "/version",
    "/items",
    "/auth",
    "/list",
    "/key",
]
RESPONSES = [200, 403, 401, 200, 404, 200, 200, 401, 200, 404]
COHORTS = [
    (
        "normal",
        sample(["/home", "/home", "/about", "/legal", "/help", "/home"], [2, 8, 3]),
        "Unknown",
    ),
    ("scripted", sample(["/metrics"] * 10, [3]), "Suspected automation"),
    (
        "scanner",
        sample(["/probe" + str(i) for i in range(10)], [0.2], [404] * 10),
        "Suspected traditional scanner",
    ),
    ("manual", sample(EXPLORE, [3, 11, 2, 15], RESPONSES), "Unknown"),
    ("adaptive", sample(EXPLORE, [0.1, 0.3, 0.2, 0.9], RESPONSES), "Suspected adaptive automation"),
    (
        "adaptive with marker",
        sample(EXPLORE, [0.1, 0.3, 0.2, 0.9], RESPONSES, True),
        "Suspected AI-assisted activity",
    ),
]


@pytest.mark.parametrize("cohort,events,expected", COHORTS)
def test_synthetic_cohorts(cohort, events, expected):
    profile = behavioral.extract(events, behavioral.Policy())
    result = detection.classify(profile, events)
    assert result["classification"] == expected
    assert result["version"] and result["sample_size"] == len(events)
    assert 0 <= result["score"] <= 100
    assert result["supporting"] or result["contradictory"]


def test_behavior_features():
    events = sample(["/docs", "/login", "/users", "/login", "/users", "/users"], [1, 2, 3, 4, 5])
    f = behavioral.extract(events, behavioral.Policy())
    assert f["duration"] == 15 and f["requests_per_second"] == 0.4
    assert f["median_interval"] == f["mean_interval"] == 3
    assert f["interval_variance"] == 2 and f["documentation"] == 1
    assert f["authentication"] == 2 and f["repeated_ratio"] == 0.5
    assert f["methods"] == {"GET": 6} and f["statuses"] == {"200": 6}
    assert ["/login", "/users", 2] in f["endpoint_transitions"]
    for row in f["matrix"].values():
        assert sum(row.values()) == pytest.approx(1, abs=1e-5)
        assert min(row.values()) > 0
    assert set(behavioral.similarity(f, f).values()) == {1}
    off = behavioral.extract(events, behavioral.Policy(markov=False))
    assert off["matrix"] == {} and "transition" not in behavioral.similarity(off, f)
    custom = behavioral.extract(events, behavioral.Policy(rules='{"API discovery":["users"]}'))
    assert custom["documentation"] == 3
    assert behavioral.similarity(custom, f)["score"] < 1
    with pytest.raises(ValueError):
        behavioral.Policy(threshold=1.2)


def test_insufficient_and_zero_time():
    short = sample(["/login"] * 3, [0])
    profile = behavioral.extract(short, behavioral.Policy())
    assert not profile["matrix"] and profile["requests_per_second"] is None
    assert detection.classify(profile, short)["classification"] == "Unknown"
    assert behavioral.similarity(profile, profile) is None


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "DB", tmp_path / "lab.sqlite3")
    monkeypatch.setitem(app.admin.config, "PASSWORD", AUTH[1])
    monkeypatch.setitem(app.api.config, "TELEMETRY", load_policy({}))
    app.initialize()
    return app.admin.test_client()


def send(ip, paths, headers=None):
    client = app.api.test_client()
    for path in paths:
        client.get(path, headers=headers or {}, environ_overrides={"REMOTE_ADDR": ip})


def get(client, path):
    response = client.get(BASE + path, auth=AUTH)
    assert response.status_code == 200
    return response.json


def change(client, aid, data, status=200):
    response = client.post(
        BASE + "actors/" + aid,
        auth=AUTH,
        json=data,
        headers={"X-CSRF-Token": get(client, "actors")["csrf"]},
    )
    assert response.status_code == status
    return response.json


def test_actor_workflow(lab):
    for i in (1, 2):
        send(f"192.0.2.{i}", ["/admin", "/docs", "/login"] * 3)
    worker.process(app.DB)
    inventory = get(lab, "actors")
    assert inventory["stats"]["suspected"] == 2
    assert inventory["stats"]["high"] == 2
    first, second = (x["id"] for x in inventory["items"])
    record = get(lab, "actors/" + first)
    assert record["relationships"][0]["other"] == second
    assert record["correlation_score"] < 80
    sid = record["members"][0]["id"]
    assert get(lab, "sessions/" + sid)["detection"]["version"] == "automation-v1"
    profile = get(lab, "fingerprints/" + sid)
    assert profile["related"][0]["behavior"]["score"] == 1
    assert profile["features"]["sample_size"] == 9
    assert profile["actor_id"] == first
    assert get(lab, "actors?q=" + sid)["total"] == 1
    assert get(lab, "actors?q=%27%20OR%201=1")["total"] == 0
    assert sum(get(lab, "overview")["classifications"].values()) == 2
    change(lab, first, {"action": "merge", "source": second})
    merged = get(lab, "actors/" + first)
    assert merged["sessions"] == 2 and merged["total"] == 18 and merged["ips"] == 2
    assert merged["audit"][0]["action"] == "merged"
    split = change(lab, first, {"action": "split", "session_id": sid})["id"]
    assert get(lab, "actors/" + split)["sessions"] == 1
    change(lab, first, {"action": "split", "session_id": sid}, 400)
    change(
        lab,
        first,
        {"action": "review", "status": "false_positive", "name": "<script>", "notes": "<test>"},
    )
    send("192.0.2.1", ["/admin"])
    worker.process(app.DB)
    assert get(lab, "actors")["stats"]["suspected"] == 1
    assert get(lab, "actors/" + split)["relationships"] == []
    assert get(lab, "actors/" + first)["notes"] == "<test>"
    assert "&lt;script&gt;" in lab.get("/actors", auth=AUTH).text


def test_identity_alone_and_legitimate_monitor(lab):
    send("192.0.2.1", ["/v1/models"] * 9)
    send("192.0.2.2", ["/admin"])
    send("192.0.2.3", ["/login"])
    worker.process(app.DB)
    assert get(lab, "actors")["total"] == 2
    for actor in get(lab, "actors")["items"]:
        assert not get(lab, "actors/" + actor["id"])["relationships"]
    clean = get(lab, "fingerprints?q=192.0.2.1")["items"][0]
    assert get(lab, "fingerprints/" + clean["id"])["actor_id"] is None
    assert get(lab, "sessions/" + clean["id"])["risk"] == 0


def test_strong_cross_ip_without_merge(lab):
    app.api.config["TELEMETRY"] = load_policy(
        {"HEADER_POLICIES": '{"x-client":"hmac"}', "TELEMETRY_HMAC_KEY": "a" * 32}
    )
    for ip in ["192.0.2.1", "198.51.100.2"]:
        send(ip, ["/admin"], {"X-Client": "synthetic-id"})
    worker.process(app.DB, worker.Settings(identifiers=("x-client",)))
    records = get(lab, "actors")
    assert records["total"] == 2
    info = get(lab, "actors/" + records["items"][0]["id"])
    assert info["correlation_score"] >= 80
    assert "synthetic-id" not in json.dumps(info)


def test_shared_token_relationship(lab, monkeypatch):
    monkeypatch.setitem(app.api.config, "HONEYTOKEN_DECOY", True)
    marker = app.api.test_client().get("/api/config/example").json["resource"]
    send("203.0.113.9", ["/v1/models"], {"X-Test": marker})
    worker.process(app.DB)
    tid = get(lab, "honeytokens")["tokens"][0]["id"]
    people = get(lab, "honeytokens/" + tid)["actors"]
    assert len(people) == 2
    info = get(lab, "actors/" + people[0])
    assert info["relationships"][0]["tokens"] == [tid]
    assert marker not in json.dumps(info)


def test_protected_endpoints(lab):
    for path in ["actors", "fingerprints", "overview", "actors/x", "fingerprints/x"]:
        assert lab.get(BASE + path).status_code == 401
        assert app.api.test_client().get(BASE + path).status_code == 404
    assert lab.post(BASE + "actors/x", auth=AUTH, json={"action": "merge"}).status_code == 403
    for path in ["/actors", "/fingerprints"]:
        assert lab.get(path).status_code == 401
        assert lab.get(path, auth=AUTH).status_code == 200


def test_replay_and_backfill(lab, monkeypatch):
    send("192.0.2.1", ["/admin"] * 10)
    monkeypatch.setenv("BEHAVIOR_WINDOW", "6")
    worker.process(app.DB)
    with closing(storage.connect(app.DB)) as db, db:
        db.execute("DELETE FROM behavioral_profiles")
        db.execute("DELETE FROM intelligence_migrations WHERE name='analysis-v1'")
    app.initialize()
    app.initialize()
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(worker.process, [app.DB, app.DB]))
    assert get(lab, "fingerprints")["items"][0]["samples"] == 6
    with queries.snapshot(app.DB) as db:
        for name in ("behavioral_profiles", "actor_sessions", "audit_events"):
            assert db.execute("SELECT count(*) FROM " + name).fetchone()[0] == 1
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_automation_error_counts():
    # Ground truth is automation vs manual activity, never AI authorship.
    cases = [(events, label not in {"normal", "manual"}) for label, events, _ in COHORTS]
    cases.extend(
        [
            (sample(["/help"] * 8, [2]), False),  # a person repeating an action on a timer
            (sample(["/health"] * 8, [2, 7, 5]), True),  # slow, jittered monitoring
        ]
    )
    confusion = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    for events, actual in cases:
        result = detection.classify(behavioral.extract(events, behavioral.Policy()), events)
        predicted = result["classification"] != "Unknown"
        confusion[("t" if predicted == actual else "f") + ("p" if predicted else "n")] += 1
    assert confusion == {"tp": 4, "tn": 2, "fp": 1, "fn": 1}


def test_analysis_retries_and_revision_guard(lab, monkeypatch):
    send("192.0.2.1", ["/admin"])
    compute = analysis.compute

    def invalid(*args):
        raise ValueError("synthetic")

    monkeypatch.setattr(analysis, "compute", invalid)
    worker.process(app.DB, worker.Settings(retries=2))
    with queries.snapshot(app.DB) as db:
        assert tuple(db.execute("SELECT attempts,error FROM analysis_jobs").fetchone()) == (
            2,
            "ValueError",
        )
    monkeypatch.setattr(analysis, "compute", compute)
    send("192.0.2.1", ["/admin"])
    worker.process(app.DB)
    assert get(lab, "fingerprints")["items"][0]["samples"] == 2
