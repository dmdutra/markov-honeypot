"""Reusable technical signatures from sanitized WSGI observations."""

import json
import os
import re

from telemetry.headers import VOLATILE, digest
from telemetry.redaction import MASK, SENSITIVE

from .queries import PAGE_SIZE, paginate

KINDS = ("header_names", "http_client", "user_agent", "custom")
VERSION = "sha256-v1"
HMAC_VALUE = re.compile("hmac-sha256:[0-9a-f]{64}")
VARIABLE = re.compile("span-id|baggage|^if-|^expires$|^last-modified$|^etag$", re.IGNORECASE)


def migrate(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS fingerprints(
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, version TEXT NOT NULL,
            characteristics TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS fingerprint_recent ON fingerprints(kind,last_seen);
        CREATE INDEX IF NOT EXISTS fingerprint_seen ON fingerprints(last_seen);
        CREATE TABLE IF NOT EXISTS session_fingerprints(
            fingerprint_id TEXT REFERENCES fingerprints(id) ON DELETE CASCADE,
            session_id TEXT REFERENCES attack_sessions(id) ON DELETE CASCADE,
            first_seen REAL NOT NULL, last_seen REAL NOT NULL, observations INTEGER NOT NULL,
            PRIMARY KEY(fingerprint_id,session_id));
        CREATE INDEX IF NOT EXISTS fp_session ON session_fingerprints(session_id);
        CREATE TABLE IF NOT EXISTS fingerprint_peers(
            fingerprint_id TEXT REFERENCES fingerprints(id) ON DELETE CASCADE,
            session_id TEXT REFERENCES attack_sessions(id) ON DELETE CASCADE,
            ip TEXT NOT NULL,PRIMARY KEY(fingerprint_id,session_id,ip));
        CREATE INDEX IF NOT EXISTS fingerprint_peer_session ON fingerprint_peers(session_id);
        CREATE TABLE IF NOT EXISTS fingerprint_jobs(
            event_id INTEGER PRIMARY KEY REFERENCES session_events(event_id) ON DELETE CASCADE,
            attempts INTEGER DEFAULT 0,error TEXT);
        CREATE TRIGGER IF NOT EXISTS queue_fingerprints AFTER INSERT ON session_events
        BEGIN INSERT OR IGNORE INTO fingerprint_jobs(event_id) VALUES(NEW.event_id); END;
    """)
    with db:
        if db.execute(
            "INSERT OR IGNORE INTO intelligence_migrations VALUES ('technical-v1')"
        ).rowcount:
            db.execute(
                "INSERT OR IGNORE INTO fingerprint_jobs(event_id) SELECT event_id FROM session_events"
            )


def normalize(name, value):
    text = " ".join(value.casefold().split())
    if name == "user-agent":
        text = re.sub(r"(/\d+)(?:\.\d+)+", r"\1", text)
    return text


def signatures(data, custom):
    names = sorted(set(data.get("header_names", [])))
    if not names:
        return
    yield "header_names", {"names": names}, {"names": names}
    headers = data.get("headers", {})
    selected = set(data.get("fingerprints", {}).get("features", []))
    present = [
        n
        for n in names
        if not VOLATILE.search(n) and not VARIABLE.search(n) and not SENSITIVE.search(n)
    ]
    features, extra, visible = {}, {}, {}
    for name in names:
        if VOLATILE.search(name) or VARIABLE.search(name):
            continue
        values = headers.get(name, [])
        if not values or MASK in values:
            continue
        if all(HMAC_VALUE.fullmatch(v) for v in values):
            if name in custom:
                extra[name] = sorted(values)
                visible[name] = ["[HMAC protected]"]
            continue
        if SENSITIVE.search(name):
            continue
        normalized = sorted(normalize(name, v) for v in values if v.strip())
        if not normalized:
            continue
        if name == "user-agent":
            yield "user_agent", {"agent": normalized}, {"agent": normalized}
        if name in selected:
            features[name] = normalized
        if name in custom:
            extra[name] = normalized
            visible[name] = normalized
    if features:
        http = {"protocol": data.get("protocol"), "presence": present, "headers": features}
        yield "http_client", http, http
    if extra:
        yield "custom", extra, visible


def process(db, settings, stop):
    custom = {
        name.lower().strip()
        for name in os.getenv("CUSTOM_FINGERPRINT_HEADERS", "").split(",")
        if name.strip()
    }
    for _ in range(settings.batch):
        if stop and stop.is_set():
            break
        row = db.execute(
            """SELECT j.event_id,se.session_id,se.at,t.details,e.ip
            FROM fingerprint_jobs j JOIN session_events se USING(event_id)
            JOIN http_telemetry t USING(event_id) JOIN events e ON e.id=j.event_id WHERE j.attempts<? ORDER BY j.event_id LIMIT 1""",
            (settings.retries,),
        ).fetchone()
        if not row:
            break
        eid, sid, at, raw, peer = row
        try:
            records = [
                (digest([kind, VERSION, features]), kind, json.dumps(public, sort_keys=True))
                for kind, features, public in signatures(json.loads(raw), custom)
            ]
        except (ValueError, AttributeError, TypeError) as exc:
            with db:
                db.execute(
                    "UPDATE fingerprint_jobs SET attempts=attempts+1,error=? WHERE event_id=?",
                    (type(exc).__name__, eid),
                )
            continue
        with db:
            if not db.execute("DELETE FROM fingerprint_jobs WHERE event_id=?", (eid,)).rowcount:
                continue
            for fid, kind, visible in records:
                db.execute(
                    """INSERT INTO fingerprints VALUES (?,?,?,?,?,?)
                    ON CONFLICT(id) DO UPDATE SET first_seen=min(first_seen,excluded.first_seen),
                    last_seen=max(last_seen,excluded.last_seen)""",
                    (fid, kind, VERSION, visible, at, at),
                )
                if peer:
                    db.execute(
                        "INSERT OR IGNORE INTO fingerprint_peers VALUES (?,?,?)", (fid, sid, peer)
                    )
                db.execute(
                    """INSERT INTO session_fingerprints VALUES (?,?,?,?,1)
                    ON CONFLICT(fingerprint_id,session_id) DO UPDATE SET
                    first_seen=min(first_seen,excluded.first_seen),
                    last_seen=max(last_seen,excluded.last_seen),observations=observations+1""",
                    (fid, sid, at, at),
                )


def inventory(db, start, filters, page):
    args = {
        "start": start,
        "q": filters.get("q", "").strip().lower(),
        "kind": filters.get("status", ""),
    }
    source = """FROM fingerprints f WHERE last_seen>=:start AND (:kind='' OR kind=:kind)
        AND (:q='' OR instr(id,:q) OR instr(lower(characteristics),:q) OR
        EXISTS(SELECT 1 FROM session_fingerprints m JOIN attack_sessions s ON s.id=m.session_id
        WHERE m.fingerprint_id=f.id AND (instr(m.session_id,:q) OR instr(s.client,:q))))"""
    stats = dict(
        db.execute(
            """SELECT count(*) total,count(*) FILTER(WHERE kind='http_client') clients,
        count(*) FILTER(WHERE kind='user_agent') agents,count(*) FILTER(WHERE kind='custom') custom """
            + source,
            args,
        ).fetchone()
    )
    paging = paginate(stats["total"], page)
    args.update(limit=PAGE_SIZE, offset=(paging["page"] - 1) * PAGE_SIZE)
    order = {"oldest": "last_seen", "requests": "observations DESC"}.get(
        filters.get("sort"), "last_seen DESC"
    )
    rows = db.execute(
        f"""SELECT f.id,f.kind,f.version,f.first_seen,f.last_seen,
        (SELECT count(*) FROM session_fingerprints WHERE fingerprint_id=f.id) sessions,
        (SELECT sum(observations) FROM session_fingerprints WHERE fingerprint_id=f.id) observations
        {source} ORDER BY {order},f.id LIMIT :limit OFFSET :offset""",
        args,
    )
    return dict(**paging, stats=stats, items=[dict(row) for row in rows])


def traits(data):
    result = set()
    for key, values in data.items():
        if key == "agent":
            result.update(
                (key, word) for value in values for word in re.findall(r"[a-z0-9]+", value)
            )
        elif isinstance(values, dict):
            result.update(traits(values))
        elif isinstance(values, list):
            result.update((key, x) for x in values if x != "[HMAC protected]")
        elif values:
            result.add((key, values))
    return result


def detail(db, fid):
    row = db.execute("SELECT * FROM fingerprints WHERE id=?", (fid,)).fetchone()
    if not row:
        return None
    result = dict(row)
    result["characteristics"] = json.loads(row["characteristics"])
    result["sessions"] = [
        dict(r)
        for r in db.execute(
            """SELECT m.session_id,m.observations,
        s.client,a.actor_id FROM session_fingerprints m JOIN attack_sessions s ON s.id=m.session_id
        LEFT JOIN actor_sessions a USING(session_id) WHERE fingerprint_id=?
        ORDER BY m.last_seen DESC LIMIT 100""",
            (fid,),
        )
    ]
    result["source_ips"] = [
        r[0]
        for r in db.execute(
            """SELECT DISTINCT ip FROM fingerprint_peers
        WHERE fingerprint_id=? LIMIT 100""",
            (fid,),
        )
    ]
    left = traits(result["characteristics"])
    related = []
    for other, raw in db.execute(
        """SELECT id,characteristics FROM fingerprints
            WHERE kind=? AND id!=? ORDER BY last_seen DESC LIMIT 100""",
        (row["kind"], fid),
    ):
        right = traits(json.loads(raw))
        if left & right:
            related.append(
                {"id": other, "jaccard": round(len(left & right) / len(left | right), 3)}
            )
    result["similar"] = sorted(related, key=lambda x: -x["jaccard"])[:10]
    return result
