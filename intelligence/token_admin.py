"""Authenticated, same-origin operator workflow for synthetic markers."""
import hmac
from contextlib import closing
from datetime import datetime, timezone
from time import time

from flask import Blueprint, abort, current_app, render_template, request

from integrations import ipinfo
from telemetry.storage import connect
from . import honeytokens as tokens
from .queries import snapshot, timestamp


def csrf(hour=None):
    # Stateless across Gunicorn workers. Bind to this admin password and hour.
    if hour is None:
        hour = int(time() // 3600)
    return hmac.digest(current_app.config["PASSWORD"].encode(),
                       f"markov/honeytokens/v1/{hour}".encode(), "sha256").hex()


def mutation():
    supplied = request.headers.get("X-CSRF-Token", "").encode()
    hour = int(time() // 3600)
    if not any(hmac.compare_digest(supplied, csrf(h).encode()) for h in (hour, hour-1)):
        abort(403)
    if request.mimetype != "application/json":
        abort(415)
    body = request.get_json()
    if not isinstance(body, dict):
        abort(400)
    return body


def routes(database, ranges):
    bp = Blueprint("honeytokens", __name__)
    base = "/api/intelligence/honeytokens"

    def inventory():
        now = time()
        period = request.args.get("range", "all")
        if period not in ranges:
            period = "all"
        start = now - ranges[period][1]*60 if period != "all" else 0
        with snapshot(database()) as db:
            data = tokens.registry(db, now, start, request.args, request.args.get("page",1,type=int))
            ipinfo.enrich_page(db, data["tokens"], group="honeytokens")
        return dict(**data, period=period,
                    updated=datetime.fromtimestamp(now, timezone.utc).strftime("%H:%M:%S"))

    @bp.get("/honeytokens")
    def page():
        return render_template("index.html", tokens_page=True, types=tokens.TYPES,
                               ranges={"all": ("All time",), **ranges}, csrf=csrf(),
                               timestamp=timestamp, **inventory())

    @bp.get(base)
    def listing():
        return dict(**inventory(), csrf=csrf())

    @bp.get(base + "/<token_id>")
    def detail(token_id):
        with snapshot(database()) as db:
            return tokens.detail(db, token_id, time()) or abort(404)

    @bp.get(base + "/<token_id>/events")
    def timeline(token_id):
        with snapshot(database()) as db:
            return tokens.timeline(db, token_id, request.args.get("page",1,type=int)) or abort(404)

    @bp.post(base)
    def create():
        data = mutation()
        kind = data.get("kind")
        ttl = data.get("ttl", current_app.config["HONEYTOKEN_TTL"])
        try:
            record, value = tokens.generate(kind, data.get("label") or kind, ttl, time())
        except ValueError as exc:
            return {"error":str(exc)}, 400
        with closing(connect(database())) as db, db:
            tokens.register(db, record)
        return {"id":record["id"], "value":value, "expires":record["expires"]}, 201

    @bp.post(base + "/<token_id>/<action>")
    def update(token_id, action):
        data = mutation()
        with closing(connect(database())) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if action == "expose":
                try:
                    changed = tokens.expose(db, token_id, data.get("location"), time(),
                                            session=data.get("session_id") or None)
                except ValueError as exc:
                    return {"error":str(exc)}, 400
            elif action == "revoke":
                changed = tokens.revoke(db, token_id, time())
            else:
                abort(404)
            if not changed:
                return {"error":"Token unavailable or transition no longer allowed"}, 409
        return {"id":token_id, "action":action}

    return bp
