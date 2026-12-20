"""Worker-only, durable delivery to exact operator-provided HTTPS endpoints."""

import hashlib
import hmac
import http.client
import json
import os
from dataclasses import dataclass
from time import time
from urllib.parse import urlsplit


def migrate(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS webhook_outbox(
            id TEXT PRIMARY KEY, destination TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL,
            created REAL NOT NULL, due REAL NOT NULL, attempts INTEGER DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'pending', last_error TEXT);
        CREATE INDEX IF NOT EXISTS webhook_ready ON webhook_outbox(destination,status,due);
        CREATE INDEX IF NOT EXISTS webhook_created ON webhook_outbox(created);
        CREATE TABLE IF NOT EXISTS webhook_rate(destination TEXT PRIMARY KEY,next_send REAL NOT NULL);
    """)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass(frozen=True)
class Config:
    destinations: dict
    secret: bytes
    timeout: float
    attempts: int
    per_minute: int

    @classmethod
    def load(cls):
        urls = json.loads(os.getenv("WEBHOOK_URLS", "[]"))
        if not isinstance(urls, list) or len(urls) > 8:
            raise ValueError("WEBHOOK_URLS must be a JSON list of up to eight HTTPS URLs")
        if not urls:
            return None
        endpoints = {}
        for url in urls:
            if (
                not isinstance(url, str)
                or not url.isascii()
                or not url.isprintable()
                or " " in url
                or "\\" in url
            ):
                raise ValueError("Invalid webhook destination")
            target = urlsplit(url)
            if (
                target.scheme != "https"
                or not target.hostname
                or target.username is not None
                or target.fragment
                or target.port == 0
                or len(url) > 2048
            ):
                raise ValueError(
                    "Only HTTPS destinations without credentials or fragments are allowed"
                )
            endpoints[digest(url)] = target
        config = cls(
            endpoints,
            os.getenv("WEBHOOK_SECRET", "").encode(),
            float(os.getenv("WEBHOOK_TIMEOUT", "3")),
            int(os.getenv("WEBHOOK_MAX_ATTEMPTS", "3")),
            int(os.getenv("WEBHOOK_PER_MINUTE", "10")),
        )
        if (
            len(config.secret) < 32
            or not 0.1 <= config.timeout <= 10
            or not 1 <= config.attempts <= 10
            or not 1 <= config.per_minute <= 600
        ):
            raise ValueError("Invalid webhook signing key or delivery limits")
        return config


def enqueue(db, config, kind, key, **fields):
    if not config:
        return
    now = time()
    for destination in config.destinations:
        message_id = digest(f"{destination}:{kind}:{key}")
        body = json.dumps(
            {"id": message_id, "type": kind, "created": int(now), **fields},
            sort_keys=True,
            separators=(",", ":"),
        )
        db.execute(
            """INSERT OR IGNORE INTO webhook_outbox
            (id,destination,kind,payload,created,due) VALUES (?,?,?,?,?,?)""",
            (message_id, destination, kind, body, now, now),
        )


def signature(secret, stamp, body):
    return "sha256=" + hmac.digest(secret, str(stamp).encode() + b"." + body, "sha256").hex()


def send(target, config, payload):
    # No redirects, environment proxies, attacker-supplied URL pieces or response bodies.
    body = payload.encode()
    stamp = int(time())
    path = target.path or "/"
    if target.query:
        path += "?" + target.query
    conn = http.client.HTTPSConnection(target.hostname, target.port, timeout=config.timeout)
    try:
        conn.request(
            "POST",
            path,
            body,
            {
                "Content-Type": "application/json",
                "X-Markov-Timestamp": str(stamp),
                "X-Markov-Signature": signature(config.secret, stamp, body),
            },
        )
        return conn.getresponse().status
    finally:
        conn.close()


def claim(db, config, destination, now):
    with db:
        db.execute("BEGIN IMMEDIATE")
        rate = db.execute(
            "SELECT next_send FROM webhook_rate WHERE destination=?", (destination,)
        ).fetchone()
        if rate and rate[0] > now:
            return None
        row = db.execute(
            """SELECT id,payload,attempts FROM webhook_outbox
            WHERE destination=? AND status='pending' AND due<=? ORDER BY due LIMIT 1""",
            (destination, now),
        ).fetchone()
        if not row:
            return None
        mid, payload, attempts = row
        if attempts >= config.attempts:
            db.execute(
                "UPDATE webhook_outbox SET status='failed',last_error='attempt limit' WHERE id=?",
                (mid,),
            )
            return None
        db.execute(
            "INSERT OR REPLACE INTO webhook_rate VALUES (?,?)",
            (destination, now + 60 / config.per_minute),
        )
        db.execute(
            "UPDATE webhook_outbox SET attempts=attempts+1,due=? WHERE id=?", (now + 60, mid)
        )
        return mid, payload, attempts + 1


def dispatch(db, config, stop=None):
    if not config:
        return
    for destination, target in config.destinations.items():
        if stop and stop.is_set():
            break
        item = claim(db, config, destination, time())
        if not item:
            continue
        mid, payload, attempt = item
        error = None
        try:
            code = send(target, config, payload)
            if not 200 <= code < 300:
                error = f"HTTP {code}"
        except (OSError, http.client.HTTPException, ValueError) as exc:
            error = type(exc).__name__
        status = "delivered" if not error else "failed" if attempt >= config.attempts else "pending"
        with db:
            db.execute(
                """UPDATE webhook_outbox SET status=?,last_error=?,due=?
                          WHERE id=? AND attempts=?""",
                (status, error, time() + 2**attempt, mid, attempt),
            )
