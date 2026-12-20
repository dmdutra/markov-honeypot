"""Authenticated read models and analyst actions for Intelligence."""

import json
import sqlite3
from contextlib import closing
from time import time

from flask import Blueprint, abort, render_template, request

from integrations import ipinfo
from telemetry.storage import connect

from . import actors, fingerprints, queries
from .token_admin import csrf, mutation

MEMBERS = """FROM threat_actors a JOIN actor_sessions m ON m.actor_id=a.id
             JOIN attack_sessions s ON s.id=m.session_id"""
ACTORS = f"""SELECT a.id,a.name,a.review,a.notes,min(s.first_seen) first_seen,
        max(s.last_seen) last_seen,count(*) sessions,sum(s.total) total,max(s.risk) risk,
        count(distinct s.client) ips {MEMBERS} WHERE a.archived=0 GROUP BY a.id"""
PROFILES = """SELECT p.session_id id,p.classification,s.last_seen,s.first_seen,
        s.total,s.client,s.risk,json_extract(p.profile,'$.status') status,
        json_extract(p.profile,'$.sample_size') samples,
        json_extract(p.detection,'$.score') score
        FROM behavioral_profiles p JOIN attack_sessions s ON s.id=p.session_id"""


def inventory(db, kind, start, now, filters, page):
    if kind == "technical":
        return fingerprints.inventory(db,start,filters,page)
    is_actor = kind == "actors"
    params = {
        "start": start,
        "now": now,
        "recent": now - 86400,
        "q": filters.get("q", "").lower().strip(),
        "status": filters.get("status", ""),
    }
    if is_actor:
        source = f"""FROM ({ACTORS}) WHERE last_seen>=:start
            AND (:status='' OR review=:status)
            AND (:q='' OR instr(lower(name),:q) OR instr(id,:q) OR id IN (
            SELECT m.actor_id FROM actor_sessions m JOIN attack_sessions s ON s.id=m.session_id
            WHERE instr(s.client,:q) OR instr(s.id,:q)))"""
        metrics = """count(*) total,count(*) FILTER(WHERE review!='false_positive') suspected,
            count(*) FILTER(WHERE last_seen>=:recent AND review!='false_positive') recent,
            count(*) FILTER(WHERE risk>=70 AND review!='false_positive') high,
            count(*) FILTER(WHERE review='pending') pending"""
    else:
        source = f"""FROM ({PROFILES}) WHERE last_seen>=:start
            AND (:status='' OR status=:status) AND (:q='' OR instr(id,:q)
            OR instr(client,:q) OR instr(lower(classification),:q))"""
        metrics = """count(*) total,count(*) FILTER(WHERE status='eligible') eligible,
            count(*) FILTER(WHERE status!='eligible') insufficient,
            count(*) FILTER(WHERE classification!='Unknown') classified"""
    stats = dict(db.execute(f"SELECT {metrics} {source}", params).fetchone())
    paging = queries.paginate(stats["total"], page)
    params.update(limit=queries.PAGE_SIZE, offset=(paging["page"] - 1) * queries.PAGE_SIZE)
    order = {"oldest": "last_seen", "risk": "risk DESC", "requests": "total DESC"}.get(
        filters.get("sort"), "last_seen DESC"
    )
    rows = db.execute(f"SELECT * {source} ORDER BY {order},id LIMIT :limit OFFSET :offset", params)
    return dict(**paging, stats=stats, items=[dict(r) for r in rows])


def links(db, sid):
    rows = db.execute(
        """SELECT CASE WHEN left_id=? THEN right_id ELSE left_id END other,
                      evidence FROM actor_correlation_evidence WHERE left_id=? OR right_id=?
                      ORDER BY score DESC LIMIT 25""",
        (sid, sid, sid),
    )
    return [dict(session_id=r["other"], **json.loads(r["evidence"])) for r in rows]


def profile(db, sid):
    row = db.execute(
        """SELECT p.*,s.total,s.client,m.actor_id FROM behavioral_profiles p
        JOIN attack_sessions s ON s.id=p.session_id
        LEFT JOIN actor_sessions m ON m.session_id=s.id WHERE s.id=?""",
        (sid,),
    ).fetchone()
    if not row:
        return None
    related = links(db, sid)
    for link in related:
        other = db.execute(
            "SELECT profile FROM behavioral_profiles WHERE session_id=?", (link["session_id"],)
        ).fetchone()
        if other:
            features = json.loads(other[0])
            link["features"] = {
                k: features[k]
                for k in ("sample_size", "median_interval", "unique_endpoints", "repeated_ratio")
            }
    return {
        "id": sid,
        "client": row["client"],
        "total": row["total"],
        "actor_id": row["actor_id"],
        "revision": row["revision"],
        "features": json.loads(row["profile"]),
        "detection": json.loads(row["detection"]),
        "related": related,
    }


def actor(db, aid):
    row = db.execute(f"SELECT * FROM ({ACTORS}) WHERE id=?", (aid,)).fetchone()
    if not row:
        return None
    result = dict(row)
    result["members"] = [
        dict(r)
        for r in db.execute(
            """SELECT s.id,s.client,s.last_seen,
        s.total,s.risk,p.classification,p.detection FROM actor_sessions m
        JOIN attack_sessions s ON m.session_id=s.id
        LEFT JOIN behavioral_profiles p ON p.session_id=s.id WHERE m.actor_id=?
        ORDER BY s.last_seen DESC LIMIT 100""",
            (aid,),
        )
    ]
    for member in result["members"]:
        member["detection"] = json.loads(member["detection"] or "null")
    joined = """FROM actor_sessions m JOIN session_events se USING(session_id)
                JOIN events e ON e.id=se.event_id WHERE m.actor_id=?"""
    for name, column in (("http", "se.http"), ("header_names", "se.names"), ("source_ips", "e.ip")):
        result[name] = [
            r[0]
            for r in db.execute(
                f"SELECT DISTINCT {column} {joined} AND {column}!='' LIMIT 100", (aid,)
            )
        ]
    result["timeline"] = [
        dict(r)
        for r in db.execute(
            f"""SELECT se.at,se.session_id,e.method,
        e.path,e.status,e.signal {joined} ORDER BY se.at DESC,se.event_id DESC LIMIT 50""",
            (aid,),
        )
    ]
    result["behaviors"] = dict(
        db.execute(
            """SELECT j.key,sum(j.value) FROM actor_sessions m
        JOIN behavioral_profiles p USING(session_id),json_each(p.profile,'$.counts') j
        WHERE m.actor_id=? GROUP BY j.key""",
            (aid,),
        )
    )
    result["honeytokens"] = [
        r[0]
        for r in db.execute(
            """SELECT t.id FROM honeytokens t
        JOIN actor_sessions m ON t.origin_session=m.session_id WHERE m.actor_id=?
        UNION SELECT h.token_id FROM honeytoken_events h JOIN session_events se USING(event_id)
        JOIN actor_sessions m USING(session_id) WHERE m.actor_id=? LIMIT 100""",
            (aid, aid),
        )
    ]
    result["audit"] = [
        {"created": r[0], "action": r[1], "details": json.loads(r[2])}
        for r in db.execute(
            "SELECT created,action,details FROM audit_events WHERE actor_id=? ORDER BY id DESC LIMIT 50",
            (aid,),
        )
    ]
    result["relationships"] = []
    for r in db.execute(
        """SELECT l.actor_id a,r.actor_id b,c.left_id,c.right_id,c.evidence
        FROM actor_correlation_evidence c JOIN actor_sessions l ON l.session_id=c.left_id
        JOIN actor_sessions r ON r.session_id=c.right_id
        JOIN threat_actors x ON x.id=l.actor_id JOIN threat_actors y ON y.id=r.actor_id
        WHERE (l.actor_id=? OR r.actor_id=?) AND x.review!='false_positive'
        AND y.review!='false_positive' ORDER BY c.score DESC LIMIT 50""",
        (aid, aid),
    ):
        result["relationships"].append(
            dict(
                other=r["b"] if r["a"] == aid else r["a"],
                left=r["left_id"],
                right=r["right_id"],
                **json.loads(r["evidence"]),
            )
        )
    result["correlation_score"] = max((r["score"] for r in result["relationships"]), default=None)
    return result


def overview(db, start, end):
    rows = db.execute(
        """SELECT classification,count(*) n FROM behavioral_profiles p
        JOIN attack_sessions s ON s.id=p.session_id
        WHERE s.last_seen>=? AND s.first_seen<? GROUP BY classification ORDER BY n DESC""",
        (start, end),
    )
    counts = {r[0]: r[1] for r in rows}
    jobs = db.execute("SELECT count(*),count(error) FROM analysis_jobs").fetchone()
    return {"classifications": counts, "pending": jobs[0], "errors": jobs[1]}


def routes(database, ranges):
    bp = Blueprint("explorer", __name__)
    options = {"all": ("All time",), **ranges}

    def listing(kind):
        now = time()
        period = request.args.get("range", "all")
        if period not in options:
            period = "all"
        start = 0 if period == "all" else now - options[period][1] * 60
        with queries.snapshot(database()) as db:
            data = inventory(
                db, kind, start, now, request.args, request.args.get("page", 1, type=int)
            )
            if kind == "fingerprints":
                ipinfo.enrich_page(db, data["items"], ip_field="client")
            else:
                ipinfo.enrich_page(db, data["items"], group=kind)
        return dict(**data, period=period, updated=queries.timestamp(now)[11:19], csrf=csrf())

    @bp.get("/actors")
    @bp.get("/fingerprints")
    @bp.get("/fingerprints/technical")
    def page():
        kind = request.path.split("/")[-1]
        return render_template(
            "index.html",
            explorer=kind,
            ranges=options,
            timestamp=queries.timestamp,
            **listing(kind),
        )

    @bp.get("/api/intelligence/actors")
    @bp.get("/api/intelligence/fingerprints")
    @bp.get("/api/intelligence/fingerprints/technical")
    def index():
        return listing(request.path.split("/")[-1])

    @bp.get("/api/intelligence/fingerprints/technical/<fid>")
    def technical(fid):
        with queries.snapshot(database()) as db:
            return fingerprints.detail(db,fid) or abort(404)

    @bp.get("/api/intelligence/fingerprints/<sid>")
    def fingerprint(sid):
        with queries.snapshot(database()) as db:
            return profile(db, sid) or abort(404)

    @bp.get("/api/intelligence/actors/<aid>")
    def candidate(aid):
        with queries.snapshot(database()) as db:
            return actor(db, aid) or abort(404)

    @bp.post("/api/intelligence/actors/<aid>")
    def change(aid):
        data = mutation()
        with closing(connect(database())) as db, db:
            db.row_factory = sqlite3.Row
            try:
                target = actors.edit(db, aid, data)
            except ValueError as exc:
                db.rollback()
                return {"error": str(exc)}, 400
        return {"id": target}

    @bp.get("/api/intelligence/overview")
    def summary():
        now = time()
        period = request.args.get("range", "1h")
        start = 0 if period == "all" else now - ranges.get(period, ranges["1h"])[1] * 60
        with queries.snapshot(database()) as db:
            return overview(db, start, now)

    return bp
