"""Private offline exports and independently authorized normalized event ingress."""

import os
import re
import secrets
from contextlib import closing
from datetime import datetime
from ipaddress import ip_address
from time import time

from flask import Blueprint, Response, abort, render_template, request

from intelligence import queries
from intelligence.honeytokens import MARKER
from telemetry.storage import connect

from . import exports, ipinfo


def migrate(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS external_events(
            id INTEGER PRIMARY KEY,source TEXT NOT NULL,external_id TEXT NOT NULL,
            category TEXT NOT NULL, observed REAL NOT NULL,received REAL NOT NULL,
            ip TEXT,severity TEXT NOT NULL, UNIQUE(source,external_id));
        CREATE INDEX IF NOT EXISTS external_time ON external_events(observed);
        CREATE INDEX IF NOT EXISTS external_received ON external_events(received);
    """)


def enabled():
    return len(os.getenv("EXTERNAL_INGEST_KEY", "").encode()) >= 32


def authorize():
    if not enabled():
        abort(404)
    supplied = request.headers.get("Authorization", "").encode()
    if not secrets.compare_digest(
        supplied, b"Bearer " + os.environ["EXTERNAL_INGEST_KEY"].encode()
    ):
        return Response(status=401, headers={"WWW-Authenticate": "Bearer"})


def normalize(data):
    required = {"source", "external_id", "category", "observed"}
    if not isinstance(data, dict) or not required <= data.keys() <= required | {"severity", "ip"}:
        raise ValueError
    for field in ("source", "external_id", "category"):
        value = data[field]
        if (
            not isinstance(value, str)
            or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}", value)
            or MARKER.search(value)
        ):
            raise ValueError
    if not isinstance(data["observed"], str):
        raise TypeError
    observed = datetime.fromisoformat(data["observed"])
    if observed.tzinfo is None or not 0 <= observed.timestamp() <= time() + 300:
        raise ValueError
    severity = data.get("severity", "unknown")
    if severity not in ("unknown", "informational", "low", "medium", "high", "critical"):
        raise ValueError
    ip = data.get("ip")
    if ip is not None:
        if not isinstance(ip, str) or "%" in ip:
            raise ValueError
        ip = str(ip_address(ip))
    return (
        data["source"],
        data["external_id"],
        data["category"],
        observed.timestamp(),
        time(),
        ip,
        severity,
    )


def inventory(db, start, args):
    where = "WHERE observed>=? AND (instr(lower(source),?) OR instr(lower(category),?) OR instr(lower(external_id),?))"
    q = args.get("q", "").strip().lower()
    values = [start, q, q, q]
    total = db.execute("SELECT count(*) FROM external_events " + where, values).fetchone()[0]
    paging = queries.paginate(total, args.get("page", 1, type=int))
    rows = db.execute(
        "SELECT * FROM external_events "
        + where
        + " ORDER BY observed DESC,id DESC LIMIT ? OFFSET ?",
        [*values, queries.PAGE_SIZE, (paging["page"] - 1) * queries.PAGE_SIZE],
    )
    counts = dict(db.execute("SELECT status,count(*) FROM webhook_outbox GROUP BY status"))
    events = [dict(row) for row in rows]
    ipinfo.enrich_page(db, events, ip_field="ip")
    return dict(**paging, events=events, delivery=counts)


def routes(database, ranges):
    bp = Blueprint("integrations", __name__)
    endpoint = "/api/intelligence/external-events"

    @bp.post(endpoint)
    def ingest():
        if request.mimetype != "application/json":
            abort(415)
        try:
            values = normalize(request.get_json())
        except (TypeError, ValueError, OverflowError, OSError):
            return {"error": "Invalid normalized security event"}, 400
        with closing(connect(database())) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM external_events WHERE received>? LIMIT 1 OFFSET 119", (time() - 60,)
            ).fetchone():
                return {"error": "Ingestion rate exceeded"}, 429
            created = db.execute(
                """INSERT INTO external_events
                  (source,external_id,category,observed,received,ip,severity) VALUES (?,?,?,?,?,?,?)
                  ON CONFLICT(source,external_id) DO NOTHING""",
                values,
            ).rowcount
        return {"accepted": bool(created)}, 201 if created else 200

    def listing():
        now = time()
        period = request.args.get("range", "all")
        if period not in ranges:
            period = "all"
        start = now - ranges[period][1] * 60 if period != "all" else 0
        with queries.snapshot(database()) as db:
            return dict(
                **inventory(db, start, request.args),
                period=period,
                updated=queries.timestamp(now)[11:19],
                ingestion_enabled=enabled(),
            )

    @bp.get(endpoint)
    def external():
        return listing()

    @bp.get("/integrations")
    def page():
        return render_template(
            "index.html",
            integrations_page=True,
            ranges={"all": ("All time",), **ranges},
            datasets=exports.DATASETS,
            formats=exports.FORMATS,
            timestamp=queries.timestamp,
            **listing(),
        )

    @bp.get("/api/intelligence/exports/<dataset>.<fmt>")
    def download(dataset, fmt):
        if dataset not in exports.DATASETS or fmt not in exports.FORMATS:
            abort(404)
        limit = request.args.get("limit", 1000, type=int)
        offset = request.args.get("offset", 0, type=int)
        if not 1 <= limit <= 5000 or not 0 <= offset <= 2**63 - 1:
            abort(400)
        with queries.snapshot(database()) as db:
            payload, more = exports.render(db, dataset, fmt, limit, offset)
        response = Response(payload, mimetype=exports.FORMATS[fmt])
        response.headers["Content-Disposition"] = f'attachment; filename="{dataset}.{fmt}"'
        response.headers["X-Content-Type-Options"] = "nosniff"
        if more:
            response.headers["X-Next-Offset"] = str(offset + limit)
        return response

    return bp
