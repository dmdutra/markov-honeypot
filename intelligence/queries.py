"""Read models for the authenticated session explorer."""
import json
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import sqlite3

from telemetry.storage import connect

PAGE_SIZE = 25
COLUMNS = """id, instance, client, first_seen, last_seen, ua, names, http,
             total, flagged, categories, risk,
             CASE WHEN closes_at <= :now THEN 'closed'
                  WHEN idle_at <= :now THEN 'idle' ELSE 'active' END AS state"""


@contextmanager
def snapshot(path):
    with closing(connect(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        yield db


def timestamp(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="milliseconds")


def summary(row):
    result = dict(row)
    result["categories"] = json.loads(row["categories"])
    result["duration"] = round(row["last_seen"] - row["first_seen"], 3)
    for name in ("first_seen", "last_seen"):
        result[name] = timestamp(row[name])
    return result


def paginate(count, page):
    pages = max(1, (count + PAGE_SIZE - 1) // PAGE_SIZE)
    page = max(1, min(page, pages))
    return dict(total=count, page=page, pages=pages)


def inventory(db, filters, start, now, page):
    args = dict(start=start, now=now)
    clauses = ["last_seen >= :start", "first_seen <= :now"]
    for key in ("q", "ip", "ua", "fingerprint", "status"):
        if filters.get(key):
            args[key] = filters[key].strip().lower()
    if "q" in args:
        clauses.append("""(instr(id,:q) OR instr(lower(client),:q) OR instr(lower(ua),:q)
                        OR instr(lower(instance),:q) OR instr(names,:q) OR instr(http,:q))""")
    if "ip" in args:
        clauses.append("instr(lower(client),:ip)")
    if "ua" in args:
        clauses.append("""EXISTS (SELECT 1 FROM session_events se
                         WHERE se.session_id=s.id AND instr(lower(se.ua),:ua))""")
    if "fingerprint" in args:
        clauses.append("""EXISTS (SELECT 1 FROM session_events se WHERE se.session_id=s.id
                         AND (instr(se.names,:fingerprint) OR instr(se.http,:fingerprint)))""")
    if "status" in args:
        clauses.append("state=:status")
    for key, op in (("min_risk", ">="), ("max_risk", "<=")):
        if filters.get(key):
            args[key] = int(filters[key])
            if not 0 <= args[key] <= 100:
                raise ValueError("Risk outside range")
            clauses.append(f"risk {op} :{key}")
    order = {"oldest":"last_seen", "risk":"risk DESC,last_seen DESC",
             "requests":"total DESC,last_seen DESC"}.get(filters.get("sort"), "last_seen DESC")
    source = f"FROM (SELECT {COLUMNS} FROM attack_sessions) s WHERE " + " AND ".join(clauses)
    stats = dict(db.execute(f"""SELECT count(*) AS total, count(*) FILTER(WHERE state='active')
        AS active, count(*) FILTER(WHERE flagged>0) AS flagged,
        round(avg(last_seen-first_seen),2) AS average_seconds {source}""", args).fetchone())
    paging = paginate(stats["total"], page)
    args.update(limit=PAGE_SIZE, offset=(paging["page"] - 1) * PAGE_SIZE)
    rows = db.execute(f"SELECT * {source} ORDER BY {order},id LIMIT :limit OFFSET :offset", args)
    jobs = dict(db.execute("""SELECT count(*) FILTER(WHERE failed=0) AS pending,
                             count(*) FILTER(WHERE failed=1) AS failed FROM session_jobs""").fetchone())
    return dict(**paging, sessions=[summary(r) for r in rows], stats=stats, jobs=jobs)


def detail(db, sid, now):
    row = db.execute(f"SELECT {COLUMNS} FROM attack_sessions WHERE id=:id",
                     dict(id=sid, now=now)).fetchone()
    if row is None:
        return None
    result = summary(row)
    joined = "FROM session_events se JOIN events e ON e.id=se.event_id WHERE se.session_id=?"
    for field, column in (("source_ips","ip"), ("user_agents","ua"), ("header_names","names"),
                          ("http_fingerprints","http")):
        result[field] = [r[0] for r in db.execute(
            f"SELECT DISTINCT {column} {joined} AND {column} != '' ORDER BY 1 LIMIT 100", (sid,))]
    result["honeytokens"] = [r[0] for r in db.execute("""
        SELECT id FROM honeytokens WHERE origin_session=?
        UNION SELECT h.token_id FROM honeytoken_events h JOIN session_events se USING(event_id)
        WHERE se.session_id=? LIMIT 100""", (sid, sid))]
    for field in ("method", "status"):
        result[field + "_distribution"] = dict(db.execute(
            f"SELECT {field},count(*) {joined} GROUP BY {field}", (sid,)))
    result["unique_endpoints"] = db.execute(
        "SELECT count(distinct endpoint) FROM session_events WHERE session_id=?", (sid,)).fetchone()[0]
    result["risk_evidence"] = dict(flagged_points=10 * row["flagged"],
                                   category_points=10 * len(result["categories"]), cap=100)
    return result


def timeline(db, sid, page):
    row = db.execute("SELECT total FROM attack_sessions WHERE id=?", (sid,)).fetchone()
    if not row:
        return None
    paging = paginate(row["total"], page)
    rows = db.execute("""SELECT se.event_id,se.at,se.evidence,e.ip,e.method,e.path,e.status,e.signal
        FROM session_events se JOIN events e ON e.id=se.event_id WHERE se.session_id=?
        ORDER BY se.at,se.event_id LIMIT ? OFFSET ?""", (sid, PAGE_SIZE, (paging["page"]-1)*PAGE_SIZE))
    events = [dict(row) for row in rows]
    for event in events:
        event["at"] = timestamp(event["at"])
        event["evidence"] = json.loads(event["evidence"])
    return dict(**paging, events=events)
