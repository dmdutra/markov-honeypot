"""Explicit export projections. Never serialize the whole telemetry/actor record."""

import csv
import io
import json
import re
from ipaddress import ip_address

from intelligence.honeytokens import MARKER
from telemetry.redaction import paths

FORMATS = {"json": "application/json", "jsonl": "application/x-ndjson", "csv": "text/csv"}
DATASETS = {
    "events": """SELECT e.id,e.created,e.ip,e.method,
        CASE WHEN t.event_id IS NOT NULL THEN e.path END AS path,e.status,e.signal
        FROM events e LEFT JOIN http_telemetry t ON t.event_id=e.id ORDER BY e.id""",
    "sessions": """SELECT id,first_seen,last_seen,client,total,flagged,risk
        FROM attack_sessions ORDER BY first_seen,id""",
    "fingerprints": """SELECT id,kind,version,first_seen,last_seen FROM fingerprints ORDER BY id""",
    "behavior": """SELECT session_id,updated,classification,
        json_extract(profile,'$.sample_size') AS sample_size,
        json_extract(profile,'$.unique_endpoints') AS unique_endpoints,
        json_extract(detection,'$.score') AS score FROM behavioral_profiles ORDER BY session_id""",
    "actors": """SELECT a.id,a.review,count(*) sessions,sum(s.total) requests,max(s.risk) risk,
        min(s.first_seen) first_seen,max(s.last_seen) last_seen FROM threat_actors a
        JOIN actor_sessions m ON a.id=m.actor_id JOIN attack_sessions s ON s.id=m.session_id
        WHERE a.archived=0 GROUP BY a.id ORDER BY a.id""",
    "activations": """SELECT h.token_id,h.event_id,h.activated,h.evidence AS channels,s.session_id
        FROM honeytoken_events h LEFT JOIN session_events s USING(event_id) ORDER BY h.event_id,h.token_id""",
    "detections": """SELECT e.id AS event_id,e.created,e.signal,e.status,s.session_id
        FROM events e LEFT JOIN session_events s ON e.id=s.event_id WHERE e.signal!='' ORDER BY e.id""",
    "external": """SELECT source,external_id,category,observed,ip,severity FROM external_events ORDER BY id""",
}


def sanitize(key, value):
    if not isinstance(value, str):
        return value
    if key in ("ip", "client"):
        try:
            return str(ip_address(value)) if "%" not in value else None
        except ValueError:
            return None
    if key == "path":
        value = paths(value.split("?")[0])[0]
    if key == "method" and not re.fullmatch("[A-Z]{1,16}", value):
        return "[redacted]"
    return MARKER.sub("[redacted]", value)


def csv_field(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def render(db, dataset, fmt, limit, offset):
    cursor = db.execute(DATASETS[dataset] + " LIMIT ? OFFSET ?", (limit + 1, offset))
    names = [column[0] for column in cursor.description]
    rows = [{k: sanitize(k, v) for k, v in zip(names, row)} for row in cursor]
    more = len(rows) > limit
    rows = rows[:limit]
    if fmt == "csv":
        buf = io.StringIO(newline="")
        writer = csv.writer(buf)
        writer.writerow(names)
        writer.writerows([csv_field(v) for v in row.values()] for row in rows)
        return buf.getvalue(), more
    if fmt == "jsonl":
        return "".join(json.dumps(row) + "\n" for row in rows), more
    return json.dumps(rows), more
