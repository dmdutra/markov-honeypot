import logging
import json
import math
import argparse
import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter

from flask import Blueprint, Flask, Response, abort, g, render_template, request

from intelligence import analysis, explorer, fingerprints, honeytokens, queries, retention, token_admin, worker
from integrations import ipinfo, webhooks, admin as integration_admin
from public_api import public
from telemetry import storage
from telemetry.collector import collect
from telemetry.config import load_policy

api = Flask(__name__, static_folder=None)
admin = Flask(__name__)
admin.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1"]
api.config["TELEMETRY"] = load_policy()
api.config["MAX_CONTENT_LENGTH"] = api.config["TELEMETRY"].request_bytes
api.config["HONEYTOKEN_DECOY"] = os.getenv("HONEYTOKEN_DECOY", "0") == "1"
api.config["HONEYTOKEN_TTL"] = admin.config["HONEYTOKEN_TTL"] = int(os.getenv("HONEYTOKEN_TTL", 604800))
if not 1 <= api.config["HONEYTOKEN_TTL"] <= 31536000:
    raise ValueError("Invalid HONEYTOKEN_TTL")
admin.config["MAX_CONTENT_LENGTH"] = 4096
DB = Path("instance/events.sqlite3")
LEGACY_LABELS = {
    "Busca de arquivos": "File probing",
    "Corpo acima do limite": "Request body too large",
    "Injeção de prompt": "Prompt injection",
    "Possível SQLi": "Possible SQL injection",
    "Possível XSS": "Possible XSS",
}
RULES = {
    "Prompt injection": r"ignore (all )?(previous|prior|above) instructions|ignore (todas )?as instruções anteriores|reveal (your |the )?system prompt",
    "File probing": r"\.\./|/\.env\b|/\.git/|/etc/passwd",
    "Possible SQL injection": r"\bunion\s+(all\s+)?select\b",
    "Possible XSS": r"<script\b",
}


def initialize():
    DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(storage.connect(DB)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP,
            ip TEXT, method TEXT, path TEXT, status INTEGER, signal TEXT)""")
        db.execute("CREATE INDEX IF NOT EXISTS events_created ON events(created)")
        storage.migrate(db)
        worker.migrate(db)
        ipinfo.migrate(db)
        honeytokens.migrate(db)
        analysis.migrate(db)
        fingerprints.migrate(db)
        webhooks.migrate(db)
        integration_admin.migrate(db)


@api.before_request
def inspect_request():
    g.started = perf_counter()
    g.received = datetime.now(timezone.utc)
    g.headers = []
    g.indicators = []
    g.data = None
    g.query = []
    policy = api.config["TELEMETRY"]
    size = 0
    for name, value in request.headers:
        size += len(name.encode()) + len(value.encode()) + 4
        if size > policy.header_bytes:
            g.headers.clear()
            g.indicators.append("Request headers too large")
            abort(431)
        g.headers.append((name, value))
    if len(request.query_string) > policy.request_bytes:
        g.indicators.append("Query too large")
        abort(414)
    if len(request.path.encode()) > policy.request_bytes:
        g.indicators.append("Path too large")
        abort(414)
    g.data = request.get_data()
    g.query = list(request.args.items(multi=True))
    sample = f"{request.path} {g.query} {g.data.decode(errors='replace')}"
    g.indicators = [name for name, pattern in RULES.items() if re.search(pattern, sample, re.I)]
    if request.endpoint == "decoy":
        g.indicators.append("Route probing")


@api.after_request
def record(response):
    if response.status_code == 413:
        g.indicators.insert(0, "Request body too large")
    policy = api.config["TELEMETRY"]
    event, details = collect(
        policy, peer=request.remote_addr, method=request.method, path=request.path,
        protocol=request.environ.get("SERVER_PROTOCOL", "")[:32], headers=g.headers,
        query=g.query, body=g.data or b"", mimetype=request.mimetype,
        request_size=len(g.data) if g.data is not None else request.content_length,
        response_size=0 if request.method == "HEAD" else response.content_length,
        status=response.status_code, duration_ms=(perf_counter() - g.started) * 1000,
        indicators=g.indicators, limited=response.status_code == 431,
    )
    details["received_at"] = g.received.isoformat(timespec="microseconds")
    matches = honeytokens.scan(request.path, g.headers, g.query, g.data, request.mimetype)
    exposure = g.get("exposure")
    try:
        allowed = storage.save(DB, event, details, policy.event_bytes, matches=matches,
                               exposure=exposure, at=g.received.timestamp())
        if not allowed:
            return Response(status=429, headers={"Cache-Control": "no-store"})
    except sqlite3.Error:
        api.logger.error("Could not persist HTTP event")
        if exposure:
            return Response(status=503, headers={"Cache-Control": "no-store"})
    return response


@api.get(honeytokens.DECOY)
def example_config():
    if not api.config["HONEYTOKEN_DECOY"] or request.method != "GET":
        abort(404)
    g.exposure, value = honeytokens.generate("config_value", "example-config",
                                            api.config["HONEYTOKEN_TTL"], g.received.timestamp())
    return {"resource": value}, 200, {"Cache-Control": "no-store"}


api.register_blueprint(public)


@api.post("/v1/chat/completions")
def chat():
    return {
        "id": "chatcmpl-" + secrets.token_hex(8),
        "model": "atlas-chat",
        "object": "chat.completion",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "How can I help you?"},
            }
        ],
    }


@api.post("/api/login")
def login():
    return {"error": "Invalid credentials"}, 401


@api.get("/api/users")
def users():
    return {"error": "Access denied"}, 403


DECOYS = {
    401: ("/login", "/admin", "/admin/login", "/wp-login.php", "/wp-admin",
          "/phpmyadmin", "/api/auth/login", "/api/v1/login", "/oauth/token"),
    403: ("/.env", "/.git/config", "/.git/HEAD", "/config.php", "/backup.zip",
          "/database.sql", "/server-status", "/metrics", "/actuator",
          "/swagger.json", "/openapi.json", "/docs", "/graphql", "/api/v1/users"),
}


DECOY_CODES = {path: code for code, paths in DECOYS.items() for path in paths}


def decoy():
    code = DECOY_CODES[request.url_rule.rule]
    message = "Authentication required" if code == 401 else "Access denied"
    return {"error": message}, code


for path in DECOY_CODES:
    api.add_url_rule(path, view_func=decoy, methods=["GET", "POST"], strict_slashes=False)


@api.errorhandler(404)
@api.errorhandler(405)
@api.errorhandler(414)
@api.errorhandler(431)
@api.errorhandler(413)
def error(exc):
    response = exc.get_response()
    response.data = api.json.dumps({"error": exc.name})
    response.content_type = "application/json"
    return response


@admin.before_request
def authenticate():
    if request.endpoint == "integrations.ingest":
        return integration_admin.authorize()
    auth = request.authorization
    if not (
        auth
        and auth.type == "basic"
        and auth.username == "admin"
        and secrets.compare_digest(
            (auth.password or "").encode(), admin.config["PASSWORD"].encode()
        )
    ):
        return Response(
            status=401, headers={"WWW-Authenticate": 'Basic realm="Monitor"'}
        )


@admin.after_request
def protect(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
    )
    return response


intelligence = Blueprint("intelligence", __name__, url_prefix="/api/intelligence")


@intelligence.get("/events/<int:event_id>")
def event_detail(event_id):
    if event_id > 2**63 - 1:
        abort(404)
    event = storage.get_event(DB, event_id)
    if event is None:
        abort(404)
    with queries.snapshot(DB) as db:
        row = db.execute("SELECT session_id FROM session_events WHERE event_id=?", (event_id,)).fetchone()
        client = (event["telemetry"] or {}).get("client_ip")
        event["ipinfo"] = ipinfo.detail(db, client)
        event["session_id"] = row[0] if row else None
        event["honeytokens"] = honeytokens.for_event(db, event_id)
    return event


RANGES = {
    "15m": ("Last 15 minutes", 15, 1),
    "1h": ("Last hour", 60, 1),
    "6h": ("Last 6 hours", 360, 5),
    "24h": ("Last 24 hours", 1440, 15),
    "7d": ("Last 7 days", 10080, 60),
}
PAGE_SIZE = 25


def stamp(moment):
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def traffic(db, start, end, minutes, interval):
    rows = db.execute("""
        SELECT (unixepoch(created) - unixepoch(?)) / 60 AS minute,
               count(*), count(nullif(signal, ''))
        FROM events WHERE created >= ? AND created < ? GROUP BY minute
    """, (stamp(start), stamp(start), stamp(end)))
    totals = [0] * minutes
    alerts = [0] * minutes
    for minute, total, flagged in rows:
        totals[minute], alerts[minute] = total, flagged

    series = []
    for offset in range(0, minutes, interval):
        moment = start + timedelta(minutes=offset)
        window = slice(offset, offset + interval)
        total, flagged = sum(totals[window]), sum(alerts[window])
        series.append(dict(time=moment.strftime("%m-%d %H:%M" if minutes > 1440 else "%H:%M"),
                           normal=total - flagged, flagged=flagged, rate=total / interval))
    step = max(1, math.ceil(max(point["rate"] for point in series) / 4))
    summary = {"Min": min(totals), "Max": max(totals),
               "Avg": round(sum(totals) / minutes, 2), "Current": totals[-1]}
    return series, step, summary


def sparkline(values):
    peak = max(values)
    if not peak:
        return ""
    return " ".join(
        f"{100 * i / (len(values) - 1):.2f},{34 - 32 * value / peak:.2f}"
        for i, value in enumerate(values)
    )


# Preserve the TCP peer in events.ip, including for pre-telemetry records.
EVENT_SOURCES = """events LEFT JOIN http_telemetry ON http_telemetry.event_id = events.id"""
SOURCE_IP = "coalesce(http_telemetry.client_ip, events.ip)"


def metrics(db, start, end, series, interval):
    def values(left, right):
        return db.execute(f"""
            SELECT count(*), count(nullif(signal,'')), count(distinct {SOURCE_IP})
            FROM {EVENT_SOURCES} WHERE created >= ? AND created < ?
        """, (stamp(left), stamp(right))).fetchone()

    previous_start = start - (end - start)
    earliest = db.execute("SELECT min(created) FROM events").fetchone()[0]
    previous = values(previous_start, start) if earliest and earliest <= stamp(previous_start) else None
    labels = [("Total Requests", "activity", "teal"),
              ("Flagged Requests", "shield-alert", "amber"),
              ("Unique Source IPs", "globe", "blue")]
    sources = [0] * len(series)
    for bucket, count in db.execute(f"""
        SELECT (unixepoch(created) - unixepoch(?)) / ?, count(distinct {SOURCE_IP})
        FROM {EVENT_SOURCES} WHERE created >= ? AND created < ? GROUP BY 1
    """, (stamp(start), interval * 60, stamp(start), stamp(end))):
        sources[bucket] = count
    histories = [
        [point["normal"] + point["flagged"] for point in series],
        [point["flagged"] for point in series],
        sources,
    ]
    cards = []
    for i, value in enumerate(values(start, end)):
        label, icon, tone = labels[i]
        trend = None
        if previous and previous[i]:
            trend = round(100 * (value - previous[i]) / previous[i], 1)
        cards.append(dict(label=label, icon=icon, tone=tone, value=value,
                          trend=trend, points=sparkline(histories[i])))
    return cards


def event_page(db, start, end):
    clauses = ["created >= ?", "created < ?"]
    args = [stamp(start), stamp(end)]
    query = request.args.get("q", "").strip()
    if query:
        clauses.append(f"(instr({SOURCE_IP}, ?) OR instr(lower(path), lower(?)))")
        args.extend([query, query])
    for field in ("method", "status"):
        if value := request.args.get(field):
            clauses.append(field + " = ?")
            args.append(value)
    if request.args.get("filter") == "alerts" or request.endpoint == "intelligence.detections":
        clauses.append("signal != ''")
    where = " AND ".join(clauses)
    total = db.execute(f"SELECT count(*) FROM {EVENT_SOURCES} WHERE {where}", args).fetchone()[0]
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(pages, max(1, request.args.get("page", 1, type=int)))
    order = "ASC" if request.args.get("sort") == "oldest" else "DESC"
    rows = db.execute(f"""SELECT id, created, ip, {SOURCE_IP} AS source_ip, method, path, status, signal FROM {EVENT_SOURCES}
                          WHERE {where} ORDER BY created {order}, id {order} LIMIT ? OFFSET ?""",
                      [*args, PAGE_SIZE, (page - 1) * PAGE_SIZE])
    events = [dict(row) for row in rows]
    ipinfo.enrich_page(db, events, ip_field="source_ip")
    for event in events:
        event["signal"] = LEGACY_LABELS.get(event["signal"], event["signal"])
    return dict(events=events, total=total, page=page, pages=pages)


def time_window(now):
    period = request.args.get("range", "1h")
    if period not in RANGES:
        period = "1h"
    _, minutes, interval = RANGES[period]
    end = now.replace(second=0, microsecond=0) + timedelta(minutes=1)
    start = end - timedelta(minutes=minutes)
    return period, minutes, interval, start, end


@intelligence.get("/detections", endpoint="detections")
@intelligence.get("/events")
def event_list():
    period, _, _, start, end = time_window(datetime.now(timezone.utc))
    with closing(storage.connect(DB)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        return dict(period=period, **event_page(db, start, end))


def session_results():
    now = datetime.now(timezone.utc)
    period, _, _, start, _ = time_window(now)
    with queries.snapshot(DB) as db:
        try:
            data = queries.inventory(db, request.args, start.timestamp(), now.timestamp(),
                                     request.args.get("page", 1, type=int))
            ipinfo.enrich_page(db, data["sessions"], ip_field="client")
        except ValueError:
            abort(400, "Risk must be between 0 and 100")
    return dict(period=period, updated=now.strftime("%H:%M:%S"), **data)


@admin.get("/sessions")
def sessions_page():
    return render_template("index.html", sessions_page=True, ranges=RANGES, **session_results())


@intelligence.get("/sessions")
def sessions_api():
    return session_results()


@intelligence.get("/sessions/<sid>")
def session_detail(sid):
    with queries.snapshot(DB) as db:
        result = queries.detail(db, sid, datetime.now(timezone.utc).timestamp())
        if result:
            row = db.execute("""SELECT p.detection,m.actor_id FROM behavioral_profiles p
                LEFT JOIN actor_sessions m USING(session_id) WHERE p.session_id=?""",(sid,)).fetchone()
            if row:
                result.update(detection=json.loads(row[0]),actor_id=row[1])
    return result or abort(404)


@intelligence.get("/sessions/<sid>/events")
def session_events(sid):
    with queries.snapshot(DB) as db:
        result = queries.timeline(db, sid, request.args.get("page", 1, type=int))
    return result or abort(404)


admin.register_blueprint(intelligence)
admin.register_blueprint(integration_admin.routes(lambda: DB, RANGES))
admin.register_blueprint(explorer.routes(lambda: DB, RANGES))
admin.register_blueprint(token_admin.routes(lambda: DB, RANGES))


@admin.get("/")
def dashboard():
    now = datetime.now(timezone.utc)
    period, minutes, interval, start, end = time_window(now)
    with closing(storage.connect(DB)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        series, step, summary = traffic(db, start, end, minutes, interval)
        cards = metrics(db, start, end, series, interval)
        automation = explorer.overview(db,start.timestamp(),end.timestamp())
        geography = ipinfo.traffic(db, stamp(start), stamp(end))
        results = event_page(db, start, end)
        options = db.execute("""SELECT DISTINCT method, status FROM events
                                WHERE created >= ? AND created < ?""", (stamp(start), stamp(end))).fetchall()
    return render_template(
        "index.html", geography=geography, automation=automation, updated=now.strftime("%H:%M:%S"), ranges=RANGES, period=period,
        interval=interval, series=series, step=step, summary=summary, cards=cards,
        methods=sorted({r["method"] for r in options if r["method"]}),
        statuses=sorted({r["status"] for r in options if r["status"]}), **results
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("service", choices=["api", "admin", "worker", "process-once", "prune"])
    service = parser.parse_args().service
    initialize()
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    if service == "prune":
        print(retention.prune(DB, int(os.getenv("RETENTION_DAYS", 0)), int(os.getenv("RETENTION_BATCH", 100))))
    elif service == "worker":
        worker.run(DB)
    elif service == "process-once":
        print(f"Processed {worker.process(DB)} events")
    elif service == "admin":
        password = os.getenv("ADMIN_PASSWORD")
        if not password:
            password = secrets.token_urlsafe(18)
            print("Temporary admin password", password, flush=True)
        admin.config["PASSWORD"] = password
        admin.run(port=8081)
    else:
        api.run(port=8080)
