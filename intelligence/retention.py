"""Explicit opt-in maintenance. Never called during startup or collection."""

from contextlib import closing
from datetime import datetime, timezone
from time import time

from telemetry.storage import connect


def prune(path, days, batch=100):
    if not 1 <= days <= 36500 or not 1 <= batch <= 1000:
        raise ValueError("Set RETENTION_DAYS (1–36500) and RETENTION_BATCH (1–1000)")
    cutoff = time() - days * 86400
    stamp = datetime.fromtimestamp(cutoff, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    counts = {}
    with closing(connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        # Remove whole session aggregates together, then drain unlinked raw rows
        # separately. Never trim the history of a surviving session.
        sessions = db.execute(
            """SELECT id FROM attack_sessions WHERE last_seen<?
            AND closes_at<? ORDER BY last_seen LIMIT ?""",
            (cutoff, time(), min(batch, 10)),
        ).fetchall()
        touched = set()
        for (sid,) in sessions:
            touched.update(
                r[0]
                for r in db.execute(
                    "SELECT fingerprint_id FROM session_fingerprints WHERE session_id=?", (sid,)
                )
            )
            db.execute("DELETE FROM attack_sessions WHERE id=?", (sid,))
        counts["sessions"] = len(sessions)
        for fid in touched:
            first, last = db.execute(
                """SELECT min(first_seen),max(last_seen)
                FROM session_fingerprints WHERE fingerprint_id=?""",
                (fid,),
            ).fetchone()
            if first is None:
                db.execute("DELETE FROM fingerprints WHERE id=?", (fid,))
            else:
                db.execute(
                    "UPDATE fingerprints SET first_seen=?,last_seen=? WHERE id=?",
                    (first, last, fid),
                )
        counts["events"] = db.execute(
            """DELETE FROM events WHERE id IN (
            SELECT e.id FROM events e WHERE e.created<? AND NOT EXISTS
            (SELECT 1 FROM session_events se WHERE se.event_id=e.id)
            ORDER BY created LIMIT ?)""",
            (stamp, batch),
        ).rowcount
        counts["ipinfo"] = db.execute(
            """DELETE FROM ipinfo_cache WHERE ip IN (
            SELECT c.ip FROM ipinfo_cache c WHERE NOT EXISTS
            (SELECT 1 FROM http_telemetry t WHERE t.client_ip=c.ip) LIMIT ?)""",
            (batch,),
        ).rowcount
        for table, field in (
            ("external_events", "received"),
            ("webhook_outbox", "created"),
            ("audit_events", "created"),
        ):
            counts[table] = db.execute(
                f"""DELETE FROM {table} WHERE id IN
                (SELECT id FROM {table} WHERE {field}<? ORDER BY {field} LIMIT ?)""",
                (cutoff, batch),
            ).rowcount
        counts["honeytokens"] = db.execute(
            """DELETE FROM honeytokens WHERE id IN (
            SELECT t.id FROM honeytokens t WHERE coalesce(t.revoked,t.expires)<?
            AND NOT EXISTS(SELECT 1 FROM honeytoken_events h WHERE h.token_id=t.id)
            AND t.origin_session IS NULL LIMIT ?)""",
            (cutoff, batch),
        ).rowcount
        counts["actors"] = db.execute(
            """DELETE FROM threat_actors WHERE id IN (
            SELECT a.id FROM threat_actors a WHERE NOT EXISTS
            (SELECT 1 FROM actor_sessions m WHERE m.actor_id=a.id) AND NOT EXISTS
            (SELECT 1 FROM audit_events h WHERE h.actor_id=a.id) LIMIT ?)""",
            (batch,),
        ).rowcount
    return counts
