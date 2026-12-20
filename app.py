import logging
import argparse
import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, Response, render_template, request

api = Flask(__name__, static_folder=None)
admin = Flask(__name__)
admin.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1"]
api.config["MAX_CONTENT_LENGTH"] = 65536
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
    with closing(sqlite3.connect(DB)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP,
            ip TEXT, method TEXT, path TEXT, status INTEGER, signal TEXT)""")
        db.execute("CREATE INDEX IF NOT EXISTS events_created ON events(created)")


@api.before_request
def inspect_request():
    body = request.get_data(as_text=True)
    sample = f"{request.path} {list(request.args.items(multi=True))} {body}"
    request.environ["honeypot.signal"] = next(
        (name for name, pattern in RULES.items() if re.search(pattern, sample, re.I)),
        "Route probing" if request.endpoint == "decoy" else "",
    )


@api.after_request
def record(response):
    signal = request.environ.get("honeypot.signal", "")
    if response.status_code == 413:
        signal = "Request body too large"
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute(
            """INSERT INTO events(ip, method, path, status, signal)
                      VALUES (?, ?, ?, ?, ?)""",
            (
                request.remote_addr,
                request.method[:16],
                request.path[:180],
                response.status_code,
                signal,
            ),
        )
    return response


@api.get("/v1/models")
def models():
    return {"object": "list", "data": [{"id": "atlas-chat", "object": "model"}]}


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
@api.errorhandler(413)
def error(exc):
    response = exc.get_response()
    response.data = api.json.dumps({"error": exc.name})
    response.content_type = "application/json"
    return response


@admin.before_request
def authenticate():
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
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    )
    return response


def request_history(db, now):
    end = now.replace(second=0, microsecond=0)
    minutes = [end - timedelta(minutes=i) for i in reversed(range(60))]
    counts = dict(db.execute(
        """SELECT substr(created, 1, 16), count(*) FROM events
           WHERE created >= ? AND created < ? GROUP BY 1""",
        (minutes[0].strftime("%Y-%m-%d %H:%M:%S"),
         (end + timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S")),
    ))
    return [(m.strftime("%H:%M"), counts.get(m.strftime("%Y-%m-%d %H:%M"), 0))
            for m in minutes]


@admin.get("/")
def dashboard():
    flagged = request.args.get("filter") == "alerts"
    where = "WHERE signal != ''" if flagged else ""
    with closing(sqlite3.connect(DB)) as db:
        db.row_factory = sqlite3.Row
        history = request_history(db, datetime.now(timezone.utc))
        stats = db.execute("""SELECT count(*), count(nullif(signal,'')), count(distinct ip)
                              FROM events""").fetchone()
        events = db.execute(
            f"SELECT * FROM events {where} ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return render_template(
        "index.html", stats=stats, history=history, events=events, flagged=flagged, labels=LEGACY_LABELS
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("service", choices=["api", "admin"])
    service = parser.parse_args().service
    initialize()
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    if service == "admin":
        password = os.getenv("ADMIN_PASSWORD")
        if not password:
            password = secrets.token_urlsafe(18)
            print("Temporary admin password", password, flush=True)
        admin.config["PASSWORD"] = password
        admin.run(port=8081)
    else:
        api.run(port=8080)
