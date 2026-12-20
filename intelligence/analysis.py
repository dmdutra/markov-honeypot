"""Coalesced SQLite jobs. Compute outside the writer transaction."""

import json
import logging
from time import time

from integrations import webhooks

from . import actors, behavioral, detection


def migrate(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS analysis_jobs (
            session_id TEXT PRIMARY KEY REFERENCES attack_sessions(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL, attempts INTEGER DEFAULT 0, error TEXT, queued INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS analysis_queue ON analysis_jobs(queued);
        CREATE TRIGGER IF NOT EXISTS queue_analysis AFTER UPDATE OF total ON attack_sessions
        BEGIN
            INSERT INTO analysis_jobs(session_id,revision,queued) VALUES(NEW.id,NEW.total,unixepoch())
            ON CONFLICT(session_id) DO UPDATE SET revision=NEW.total,attempts=0,error=NULL;
        END;
        CREATE TABLE IF NOT EXISTS behavioral_profiles (
            session_id TEXT PRIMARY KEY REFERENCES attack_sessions(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL, updated REAL NOT NULL, profile TEXT NOT NULL,
            classification TEXT NOT NULL, detection TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS profiles_updated ON behavioral_profiles(updated);
        CREATE INDEX IF NOT EXISTS profiles_class ON behavioral_profiles(classification);
        CREATE TABLE IF NOT EXISTS session_anchors(
            session_id TEXT REFERENCES attack_sessions(id) ON DELETE CASCADE,
            kind TEXT, value TEXT, PRIMARY KEY(session_id,kind,value));
        CREATE INDEX IF NOT EXISTS anchors_lookup ON session_anchors(kind,value);
        CREATE TABLE IF NOT EXISTS threat_actors (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, review TEXT DEFAULT 'pending',
            notes TEXT DEFAULT '', archived INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS actor_sessions (
            session_id TEXT PRIMARY KEY REFERENCES attack_sessions(id) ON DELETE CASCADE,
            actor_id TEXT NOT NULL REFERENCES threat_actors(id));
        CREATE INDEX IF NOT EXISTS actor_members ON actor_sessions(actor_id);
        CREATE TABLE IF NOT EXISTS actor_correlation_evidence (
            left_id TEXT REFERENCES attack_sessions(id) ON DELETE CASCADE,
            right_id TEXT REFERENCES attack_sessions(id) ON DELETE CASCADE,
            score INTEGER NOT NULL, evidence TEXT NOT NULL, PRIMARY KEY(left_id,right_id));
        CREATE INDEX IF NOT EXISTS correlation_reverse ON actor_correlation_evidence(right_id);
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY, actor_id TEXT REFERENCES threat_actors(id),
            created REAL NOT NULL, action TEXT NOT NULL, details TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS actor_audit ON audit_events(actor_id,created);
    """)
    with db:
        if db.execute(
            "INSERT OR IGNORE INTO intelligence_migrations VALUES ('analysis-v1')"
        ).rowcount:
            db.execute("""INSERT OR IGNORE INTO analysis_jobs(session_id,revision,queued)
                          SELECT id,total,unixepoch() FROM attack_sessions WHERE total>0""")


def compute(db, sid, policy):
    current = db.execute("SELECT * FROM attack_sessions WHERE id=?", (sid,)).fetchone()
    events = db.execute(
        """SELECT se.at,se.endpoint,se.token,e.status,e.method
        FROM session_events se JOIN events e ON e.id=se.event_id
        WHERE session_id=? ORDER BY se.at DESC,se.event_id DESC LIMIT ?""",
        (sid, policy.window),
    ).fetchall()[::-1]
    profile = behavioral.extract(events, policy)
    verdict = detection.classify(profile, events)
    keys = actors.anchors(db, current)
    # Indexed direct links remain discoverable outside the recent profile window.
    candidates = set()
    for kind, value in sorted(keys):
        candidates.update(
            r[0]
            for r in db.execute(
                """SELECT session_id FROM session_anchors
            WHERE kind=? AND value=? AND session_id!=? LIMIT ?""",
                (kind, value, sid, policy.comparisons),
            )
        )
        if len(candidates) >= policy.comparisons:
            break
    selected = sorted(candidates)[: policy.comparisons]
    if profile["status"] == "eligible":
        selected.extend(
            r[0]
            for r in db.execute(
                """SELECT session_id FROM behavioral_profiles
            WHERE session_id!=? ORDER BY updated DESC LIMIT ?""",
                (sid, policy.comparisons),
            )
        )
    links = {}
    for other in dict.fromkeys(selected):
        previous = db.execute(
            """SELECT s.*,p.profile,p.revision FROM attack_sessions s
            JOIN behavioral_profiles p ON p.session_id=s.id WHERE s.id=?""",
            (other,),
        ).fetchone()
        if not previous:
            continue
        shared = keys.intersection(
            tuple(r)
            for r in db.execute(
                "SELECT kind,value FROM session_anchors WHERE session_id=?", (other,)
            )
        )
        scores = behavioral.similarity(profile, json.loads(previous["profile"]))
        evidence = actors.evidence(current, previous, shared, scores, policy.threshold)
        if evidence:
            links[other] = (previous["revision"], evidence)
    return current, profile, verdict, keys, links


def store(db, result, hooks=None):
    current, profile, verdict, keys, links = result
    sid = current["id"]
    db.execute(
        """INSERT INTO behavioral_profiles VALUES (?,?,?,?,?,?)
        ON CONFLICT(session_id) DO UPDATE SET revision=excluded.revision,updated=excluded.updated,
        profile=excluded.profile,classification=excluded.classification,detection=excluded.detection""",
        (
            sid,
            current["total"],
            time(),
            json.dumps(profile),
            verdict["classification"],
            json.dumps(verdict),
        ),
    )
    db.execute("DELETE FROM session_anchors WHERE session_id=?", (sid,))
    db.executemany("INSERT INTO session_anchors VALUES (?,?,?)", ((sid, k, v) for k, v in keys))
    db.execute("DELETE FROM actor_correlation_evidence WHERE left_id=? OR right_id=?", (sid, sid))

    def candidate(session_id):
        actor = actors.ensure_candidate(db, session_id)
        if actor:
            webhooks.enqueue(
                db, hooks, "actor.created", actor, actor_id=actor, session_id=session_id
            )

    if current["risk"] >= 70:
        webhooks.enqueue(db, hooks, "session.high_risk", sid, session_id=sid, risk=current["risk"])
    if current["flagged"]:
        candidate(sid)
    for other, (revision, evidence) in links.items():
        if not db.execute(
            "SELECT 1 FROM behavioral_profiles WHERE session_id=? AND revision=?", (other, revision)
        ).fetchone():
            continue
        db.execute(
            "INSERT INTO actor_correlation_evidence VALUES (?,?,?,?)",
            (*sorted((sid, other)), evidence["score"], json.dumps(evidence)),
        )
        scores = evidence["behavior"]
        if scores and scores["score"] >= evidence["threshold"]:
            pair = sorted((sid, other))
            webhooks.enqueue(
                db, hooks, "behavior.matched", ":".join(pair), sessions=pair, score=scores["score"]
            )
        if evidence["tokens"]:
            candidate(other)
            candidate(sid)
    db.execute("DELETE FROM analysis_jobs WHERE session_id=?", (sid,))


def process(db, settings, stop=None, hooks=None):
    policy = behavioral.Policy.load()
    for _ in range(settings.batch):
        if stop and stop.is_set():
            break
        with db:
            db.execute("BEGIN")
            job = db.execute(
                """SELECT session_id,revision FROM analysis_jobs WHERE attempts<?
                ORDER BY queued,rowid LIMIT 1""",
                (settings.retries,),
            ).fetchone()
            if not job:
                return
            sid, revision = job
            try:
                result = compute(db, sid, policy)
            except (ValueError, TypeError, KeyError, ArithmeticError, IndexError) as exc:
                failure = type(exc).__name__
                result = None
        with db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute(
                "SELECT 1 FROM analysis_jobs WHERE session_id=? AND revision=?", (sid, revision)
            ).fetchone():
                continue
            if result is None:
                logging.getLogger(__name__).warning("Analysis failed for session %s", sid)
                db.execute(
                    "UPDATE analysis_jobs SET attempts=attempts+1,error=? WHERE session_id=?",
                    (failure, sid),
                )
            else:
                store(db, result, hooks)
