"""SQLite storage shared by the public collector and private reader."""
import json
import sqlite3
from contextlib import closing

from intelligence import honeytokens


def connect(path):
    db = sqlite3.connect(path, timeout=5)
    db.execute("PRAGMA foreign_keys=ON")
    return db


def migrate(db):
    db.execute("CREATE INDEX IF NOT EXISTS events_ip ON events(ip)")
    db.execute("""CREATE TABLE IF NOT EXISTS http_telemetry (
        event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
        client_ip TEXT, details TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS telemetry_client ON http_telemetry(client_ip)")


def encode_details(event, details, limit):
    def encode():
        return json.dumps(details, separators=(",", ":"))

    budget = limit - len(json.dumps(event)) - 128
    payload = encode()
    if len(payload) > budget:
        details["truncated"] = True
        for key in ("body", "query", "headers", "standard_headers", "custom_headers",
                    "header_names", "fingerprints", "host", "user_agent"):
            details.pop(key, None)
            payload = encode()
            if len(payload) <= budget:
                break
    if len(payload) > budget:
        payload = '{"truncated":true}'
    # Final guard for markers embedded in unusual places, e.g. DNS labels
    # inside retained origins or attacker-controlled header names.
    return honeytokens.MARKER.sub("[redacted]", payload)


def save(path, event, details, limit, *, matches=None, exposure=None, at=None):
    payload = encode_details(event, details, limit) if not matches and not exposure else None
    allowed = True
    with closing(connect(path)) as db, db:
        if exposure:
            db.execute("BEGIN IMMEDIATE")
            allowed = honeytokens.capacity(db, at)
            if not allowed:
                event["status"] = 429
                details["response_bytes"] = 0
        cursor = db.execute("""INSERT INTO events(ip,method,path,status,signal)
                               VALUES (:ip,:method,:path,:status,:signal)""", event)
        if exposure and allowed:
            honeytokens.register(db, exposure)
            honeytokens.expose(db, exposure["id"], honeytokens.DECOY, at, event=cursor.lastrowid)
        if matches and honeytokens.activate(db, cursor.lastrowid, matches, at):
            details["indicators"].insert(0, honeytokens.ALERT)
            event["signal"] = honeytokens.ALERT
            db.execute("UPDATE events SET signal=? WHERE id=?", (event["signal"], cursor.lastrowid))
        if payload is None:
            payload = encode_details(event, details, limit)
        db.execute("INSERT INTO http_telemetry(event_id,client_ip,details) VALUES (?,?,?)",
                   (cursor.lastrowid, details["client_ip"], payload))
    return allowed


def get_event(path, event_id):
    with closing(connect(path)) as db:
        db.row_factory = sqlite3.Row
        row = db.execute("""SELECT e.*, t.details FROM events e
                            LEFT JOIN http_telemetry t ON e.id=t.event_id
                            WHERE e.id=?""", (event_id,)).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["telemetry"] = json.loads(result.pop("details") or "null")
    return result
