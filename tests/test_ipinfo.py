from time import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

import app
from integrations import ipinfo
from intelligence import honeytokens, retention, worker
from telemetry.storage import connect


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "DB", tmp_path / "geo.db")
    monkeypatch.setitem(app.admin.config, "PASSWORD", "test")
    monkeypatch.setenv("IPINFO_MODE", "legacy")
    monkeypatch.delenv("IPINFO_TOKEN", raising=False)
    app.initialize()
    with closing(connect(app.DB)) as db:
        yield db


def request_from(ip):
    app.api.test_client().get("/test", environ_overrides={"REMOTE_ADDR": ip})


def admin(path):
    return app.admin.test_client().get(path, auth=("admin", "test"))


def test_cached_lookup_and_map(db, monkeypatch):
    calls = []

    def lookup(ip, token, core):
        calls.append(ip)
        return 200, dict(ip=ip, country="BR", city="<script>test</script>",
                         org="AS123 Example", loc="-23.55,-46.63", unexpected="ignored")

    monkeypatch.setattr(ipinfo, "lookup", lookup)
    request_from("8.8.8.8")
    request_from("8.8.8.8")
    worker.process(app.DB)
    app.initialize()
    request_from("8.8.8.8")
    with db:
        db.execute("UPDATE ipinfo_limit SET next_call=0")
    worker.process(app.DB)
    assert calls == ["8.8.8.8"]
    event = admin("/api/intelligence/events/3").json
    assert event["ipinfo"]["asn"] == "AS123"
    assert "unexpected" not in event["ipinfo"]
    page = admin("/").text
    assert "3 of 3 requests mapped" in page
    assert page.count('class="geo-dot') == 1
    assert "&lt;script&gt;test&lt;/script&gt;" in page
    assert "<script>test</script>" not in page
    with db:
        db.execute("UPDATE events SET created=datetime('now','-2 hours')")
    assert "0 of 0 requests mapped" in admin("/?range=1h").text
    assert "3 of 3 requests mapped" in admin("/?range=24h").text
    assert len(calls) == 1


def test_concurrent_workers(db, monkeypatch):
    calls = []
    request_from("8.8.8.8")

    def lookup(ip, token, core):
        calls.append(ip)
        return 200, {"ip": ip, "country": "US"}

    def process(_):
        with closing(connect(app.DB)) as conn:
            ipinfo.process(conn)

    monkeypatch.setattr(ipinfo, "lookup", lookup)
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(process, range(8)))
    assert len(calls) == 1
    assert ipinfo.detail(db, "8.8.8.8")["country"] == "US"
    assert "0 of 1 requests mapped" in admin("/").text


def test_offline_nonpublic_and_rate_limit(db, monkeypatch):
    calls = []

    def limited(ip, token, core):
        calls.append(ip)
        return 429, None

    monkeypatch.setattr(ipinfo, "lookup", limited)
    for value in ("::1", "10.42.0.8", "192.0.2.1", "224.0.0.1", "invalid"):
        request_from(value)
    ipinfo.process(db)
    assert calls == []
    request_from("8.8.8.8")
    monkeypatch.delenv("IPINFO_MODE")
    ipinfo.process(db)
    assert calls == []
    monkeypatch.setenv("IPINFO_MODE", "legacy")
    ipinfo.process(db)
    request_from("1.1.1.1")
    ipinfo.process(db)
    assert calls == ["8.8.8.8"]
    assert db.execute("SELECT error FROM ipinfo_cache WHERE ip='8.8.8.8'").fetchone()[0] == "HTTP 429"


def test_core_and_invalid_data():
    ip = "2606:4700:4700::1111"
    data, lat, lon = ipinfo.normalize({
        "ip": ip, "geo": {"latitude": 0, "longitude": -1, "city": "Example"},
        "as": {"asn": "AS1", "name": "Provider"}}, ip)
    assert (lat, lon, data["org"]) == (0, -1, "Provider")
    for loc in ("nan,0", "100,1", "0,181", "bad"):
        with pytest.raises(ValueError):
            ipinfo.normalize({"ip": ip, "loc": loc}, ip)


def test_backfill_and_cleanup(db):
    request_from("8.8.8.8")
    with db:
        db.execute("DELETE FROM intelligence_migrations WHERE name='ipinfo-v1'")
        db.execute("DROP TRIGGER queue_ipinfo")
        db.execute("DROP TABLE ipinfo_cache")
        db.execute("UPDATE events SET created=datetime('now','-3 days')")
    app.initialize()
    assert db.execute("SELECT ip FROM ipinfo_cache").fetchone()[0] == "8.8.8.8"
    assert retention.prune(app.DB, 1)["ipinfo"] == 1


def test_inventory_columns_from_cache(db, monkeypatch):
    monkeypatch.delenv("IPINFO_MODE")
    monkeypatch.setattr(ipinfo, "lookup", lambda *_: pytest.fail("Unexpected lookup"))
    record, value = honeytokens.generate("api_key", "test", 600, time())
    with db:
        honeytokens.register(db, record)
        honeytokens.expose(db, record["id"], "test", time())
        db.execute("""INSERT INTO external_events VALUES
                      (1,'test','abc','sample',unixepoch(),unixepoch(),'192.0.2.1','low')""")
    for ip in ["192.0.2.1", "192.0.2.2"]:
        app.api.test_client().get("/admin", headers={"X-Test": value},
                                  environ_overrides={"REMOTE_ADDR": ip})
    worker.process(app.DB)
    assert admin("/api/intelligence/events").json["events"][0]["asn"] is None
    with db:
        db.execute("""UPDATE ipinfo_cache SET data='{"asn":"AS64501","org":"AS64501 Example Network","country":"Brazil"}'
                      WHERE ip='192.0.2.1'""")
        db.execute("""UPDATE ipinfo_cache SET data='{"asn":"AS64502","org":"Other Network","country_code":"PT"}'
                      WHERE ip='192.0.2.2'""")
    for url in ("/", "/sessions", "/fingerprints", "/actors", "/fingerprints/technical",
                "/honeytokens", "/integrations"):
        page = admin(url)
        assert page.status_code == 200
        assert "<th>ASN</th>" in page.text and "<th>Country</th>" in page.text
        assert "<th>Org</th>" in page.text and "Example Network" in page.text, url
        assert "AS64501" in page.text and "Brazil" in page.text, url
    sessions = admin("/api/intelligence/sessions").json["sessions"]
    assert {(s["asn"], s["country"]) for s in sessions} == {("AS64501", "Brazil"), ("AS64502", "PT")}
    signatures = admin("/api/intelligence/fingerprints/technical").json["items"]
    assert signatures[0]["asns"] == ["AS64501", "AS64502"]
    assert signatures[0]["orgs"] == ["Example Network", "Other Network"]
    assert {s["org"] for s in sessions} == {"Example Network", "Other Network"}
    assert signatures[0]["countries"] == ["Brazil", "PT"]
    assert "AS64501, AS64502" in admin("/fingerprints/technical").text
    with db:
        db.execute("""UPDATE ipinfo_cache SET data='{"country":"<script>example</script>"}'""")
    assert "&lt;script&gt;example&lt;/script&gt;" in admin("/").text
