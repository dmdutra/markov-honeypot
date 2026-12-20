"""Durable, bounded session work queue. Run explicitly, never at Flask import."""
import json
import logging
import signal
import sqlite3
import threading
from contextlib import closing
from uuid import uuid4

from integrations import ipinfo, webhooks
from telemetry.storage import connect
from . import analysis, fingerprints
from .sessions import Settings, correlate, observe, risk


def migrate(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS attack_sessions (
            id TEXT PRIMARY KEY, instance TEXT NOT NULL, client TEXT,
            first_seen REAL NOT NULL, last_seen REAL NOT NULL,
            idle_at REAL NOT NULL, closes_at REAL NOT NULL,
            identifiers TEXT NOT NULL, ua TEXT, names TEXT, http TEXT,
            last_endpoint TEXT, total INTEGER NOT NULL DEFAULT 0,
            flagged INTEGER NOT NULL DEFAULT 0, risk INTEGER NOT NULL DEFAULT 0,
            categories TEXT NOT NULL DEFAULT '[]');
        CREATE INDEX IF NOT EXISTS sessions_lookup ON attack_sessions(instance,client,last_seen);
        CREATE INDEX IF NOT EXISTS sessions_last ON attack_sessions(last_seen);
        CREATE TABLE IF NOT EXISTS session_events (
            event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
            session_id TEXT NOT NULL REFERENCES attack_sessions(id) ON DELETE CASCADE,
            at REAL NOT NULL, endpoint TEXT, ua TEXT, names TEXT, http TEXT,
            token TEXT, evidence TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS session_timeline ON session_events(session_id,at,event_id);
        CREATE INDEX IF NOT EXISTS session_names ON session_events(names);
        CREATE INDEX IF NOT EXISTS session_http ON session_events(http);
        CREATE TABLE IF NOT EXISTS session_jobs (
            event_id INTEGER PRIMARY KEY REFERENCES http_telemetry(event_id) ON DELETE CASCADE,
            attempts INTEGER NOT NULL DEFAULT 0, error TEXT, failed INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS session_ready ON session_jobs(failed,event_id);
        CREATE TRIGGER IF NOT EXISTS queue_telemetry AFTER INSERT ON http_telemetry
        BEGIN
            INSERT OR IGNORE INTO session_jobs(event_id) VALUES (NEW.event_id);
        END;
        CREATE TABLE IF NOT EXISTS intelligence_migrations(name TEXT PRIMARY KEY);
    """)
    with db:
        if db.execute("INSERT OR IGNORE INTO intelligence_migrations VALUES ('sessions-v1')").rowcount:
            db.execute("""INSERT OR IGNORE INTO session_jobs(event_id)
                          SELECT event_id FROM http_telemetry""")


def assign(db, row, settings, hooks=None):
    obs = observe(row, settings)
    hits = db.execute("""SELECT h.token_id,t.origin_session FROM honeytoken_events h
                         JOIN honeytokens t ON t.id=h.token_id WHERE h.event_id=?
                         ORDER BY h.token_id""", (obs["event_id"],)).fetchall()
    if hits:
        obs["token"] = hits[0][0]
        obs["origins"] = {r[1] for r in hits if r[1]}
    candidates = []
    if obs["client"] and obs["instance"]:
        candidates = db.execute("""
            SELECT * FROM attack_sessions WHERE instance=? AND client=?
            AND last_seen >= ? AND last_seen <= ? AND first_seen <= ?
            ORDER BY last_seen DESC LIMIT 65
        """, (obs["instance"], obs["client"], obs["at"] - settings.timeout,
              obs["at"] + settings.maximum, obs["at"] + settings.timeout)).fetchall()
    if obs["origins"] and not any(r["id"] in obs["origins"] for r in candidates):
        # A different client can form a separate series of reuses, but can
        # never acquire the original session solely by presenting its marker.
        obs["identifiers"]["$tokens"] = [r[0] for r in hits if r[1]]
        obs["remote_origins"] = obs["origins"]
        obs["origins"] = set()
    if len(candidates) > 64:
        session, evidence = None, dict(decision="created", reasons=["Candidate limit"], score=0)
    else:
        session, evidence = correlate(obs, candidates, settings)
    evidence.update(version=1, threshold=settings.threshold)
    if hits:
        evidence["honeytokens"] = [r[0] for r in hits]
        evidence["origin_sessions"] = sorted(obs.get("remote_origins", obs["origins"]))
    at = obs["at"]
    if session is None:
        sid = uuid4().hex
        db.execute("""INSERT INTO attack_sessions
            (id,instance,client,first_seen,last_seen,idle_at,closes_at,identifiers)
            VALUES (?,?,?,?,?,?,?,?)""",
            (sid, obs["instance"], obs["client"], at, at, at, at,
             json.dumps(obs["identifiers"], sort_keys=True)))
        first = last = at
        categories = set()
        flagged = 0
    else:
        sid = session["id"]
        first, last = min(at, session["first_seen"]), max(at, session["last_seen"])
        categories = set(json.loads(session["categories"]))
        flagged = session["flagged"]
        evidence["out_of_order"] = at < last
    categories.update(obs["indicators"])
    flagged += bool(obs["indicators"])
    obs.update(sid=sid, evidence=json.dumps(evidence))
    db.execute("""INSERT INTO session_events
        (event_id,session_id,at,endpoint,ua,names,http,token,evidence)
        VALUES (:event_id,:sid,:at,:endpoint,:ua,:names,:http,:token,:evidence)""", obs)
    for hit in hits:
        webhooks.enqueue(db,hooks,"honeytoken.activated",f"{hit[0]}:{obs['event_id']}",
                         token_id=hit[0],event_id=obs["event_id"],session_id=sid)
    db.execute("UPDATE honeytokens SET origin_session=? WHERE origin_event=?", (sid, obs["event_id"]))
    if at == last:
        db.execute("""UPDATE attack_sessions SET ua=:ua,names=:names,http=:http,
                    last_endpoint=:endpoint WHERE id=:sid""", obs)
    db.execute("""UPDATE attack_sessions SET first_seen=?, last_seen=?, idle_at=?,
               closes_at=?, total=total+1, flagged=?, risk=?, categories=? WHERE id=?""",
               (first, last, last + settings.idle,
                min(first + settings.maximum, last + settings.timeout),
                flagged, risk(flagged, categories), json.dumps(sorted(categories)), sid))


def process(path, settings=None, stop=None):
    settings = settings or Settings.load()
    hooks = webhooks.Config.load()
    done = 0
    with closing(connect(path)) as db:
        db.row_factory = sqlite3.Row
        for _ in range(settings.batch):
            if stop and stop.is_set():
                break
            # Only one writer claims the next event. Assignment, counters and
            # acknowledgement commit together, including after a restart.
            with db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("""SELECT j.event_id,t.details,e.created,e.ip,e.path,e.signal
                    FROM session_jobs j JOIN http_telemetry t USING(event_id)
                    JOIN events e ON e.id=j.event_id
                    WHERE failed=0 ORDER BY j.event_id LIMIT 1""").fetchone()
                if not row:
                    break
                key = (row["event_id"],)
                db.execute("SAVEPOINT assignment")
                try:
                    if not db.execute("SELECT 1 FROM session_events WHERE event_id=?", key).fetchone():
                        assign(db, row, settings, hooks)
                except (ValueError, TypeError, KeyError, AttributeError, OverflowError,
                        sqlite3.IntegrityError) as exc:
                    db.execute("ROLLBACK TO assignment")
                    db.execute("""UPDATE session_jobs SET attempts=attempts+1,error=?,
                               failed=(attempts+1>=?) WHERE event_id=?""",
                               (type(exc).__name__, settings.retries, *key))
                    logging.warning("Session assignment failed for event %s", row["event_id"])
                else:
                    db.execute("DELETE FROM session_jobs WHERE event_id=?", key)
                    done += 1
        fingerprints.process(db, settings, stop)
        analysis.process(db, settings, stop, hooks)
        webhooks.dispatch(db,hooks,stop)
        if not stop or not stop.is_set():
            ipinfo.process(db)
    return done


def run(path):
    settings = Settings.load()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    while not stop.is_set():
        try:
            process(path, settings, stop)
        except sqlite3.OperationalError:
            logging.error("Session database unavailable, retrying next interval")
        stop.wait(settings.interval)
