"""Synthetic markers only. No credential validation or outbound requests."""
import hashlib
import json
import re
import secrets
from urllib.parse import parse_qsl

TYPES = {
    "api_key": "Synthetic API credential",
    "access_token": "Synthetic access token",
    "resource_id": "Resource identifier",
    "config_value": "Configuration value",
    "canary_url": "Canary URL",
    "custom": "Custom marker",
}
MARKER = re.compile(r"mh_[0-9a-f]{48}", re.I | re.ASCII)
LABEL = re.compile(r"/?[a-zA-Z0-9][a-zA-Z0-9._/-]{0,63}")
ALERT = "Honeytoken activated"
DECOY = "/api/config/example"
MAX_CANDIDATES = 64


def migrate(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS honeytokens (
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL,
            digest TEXT NOT NULL UNIQUE, created REAL NOT NULL, expires REAL NOT NULL,
            exposed REAL, revoked REAL, location TEXT,
            origin_session TEXT REFERENCES attack_sessions(id) ON DELETE SET NULL,
            origin_event INTEGER UNIQUE REFERENCES events(id) ON DELETE SET NULL,
            activations INTEGER NOT NULL DEFAULT 0, first_activation REAL, last_activation REAL);
        CREATE INDEX IF NOT EXISTS honey_created ON honeytokens(created);
        CREATE INDEX IF NOT EXISTS honey_fixture ON honeytokens(created) WHERE origin_event IS NOT NULL;
        CREATE INDEX IF NOT EXISTS honey_origin ON honeytokens(origin_session);
        CREATE INDEX IF NOT EXISTS honey_expires ON honeytokens(expires);
        CREATE TABLE IF NOT EXISTS honeytoken_events (
            token_id TEXT NOT NULL REFERENCES honeytokens(id),
            event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
            activated REAL NOT NULL, evidence TEXT NOT NULL,
            PRIMARY KEY(token_id,event_id));
        CREATE INDEX IF NOT EXISTS honey_event ON honeytoken_events(event_id);
        CREATE INDEX IF NOT EXISTS honey_timeline ON honeytoken_events(token_id,activated);
        CREATE INDEX IF NOT EXISTS honey_activated ON honeytoken_events(activated);
    """)


def digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def generate(kind, label, ttl, now):
    if not isinstance(kind, str) or kind not in TYPES:
        raise ValueError("Invalid token type")
    if type(ttl) is not int or not 1 <= ttl <= 31536000:
        raise ValueError("Lifetime must be 1 to 31536000 seconds")
    if not isinstance(label, str) or not LABEL.fullmatch(label) or MARKER.search(label):
        raise ValueError("Use a short non-secret label with letters, numbers, . _ / or -")
    if kind == "custom" and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,23}", label):
        raise ValueError("Custom prefixes must start with a letter and use 1–24 letters, digits, _ or -")
    marker = "mh_" + secrets.token_hex(24)
    # Root-relative references cannot select a destination via Host or proxy headers.
    value = "/canary/" + marker if kind == "canary_url" else marker
    if kind == "custom":
        value = label + "." + marker
    record = dict(id=secrets.token_hex(16), kind=kind, label=label,
                  digest=digest(marker), created=now, expires=now + ttl)
    return record, value


def register(db, record):
    db.execute("""INSERT INTO honeytokens(id,kind,label,digest,created,expires)
                  VALUES (:id,:kind,:label,:digest,:created,:expires)""", record)


def expose(db, token_id, location, now, session=None, event=None):
    if not isinstance(location, str) or not LABEL.fullmatch(location) or MARKER.search(location):
        raise ValueError("Provide a non-secret placement label or local path")
    if session is not None and (not isinstance(session, str) or not db.execute(
            "SELECT 1 FROM attack_sessions WHERE id=?", (session,)).fetchone()):
        raise ValueError("Unknown session")
    return db.execute("""UPDATE honeytokens SET exposed=?,location=?,origin_session=?,origin_event=?
        WHERE id=? AND exposed IS NULL AND revoked IS NULL AND expires>?""",
        (now, location, session, event, token_id, now)).rowcount


def revoke(db, token_id, now):
    return db.execute("""UPDATE honeytokens SET revoked=?
        WHERE id=? AND revoked IS NULL AND expires>?""", (now, token_id, now)).rowcount


def body_strings(raw, mimetype):
    if mimetype == "application/x-www-form-urlencoded":
        for _, value in parse_qsl(raw.decode(errors="replace")):
            yield value
    elif mimetype == "application/json" or mimetype.endswith("+json"):
        try:
            stack = [json.loads(raw)]
        except (ValueError, RecursionError):
            return
        while stack:
            obj = stack.pop()
            if isinstance(obj, str):
                yield obj
            elif isinstance(obj, dict):
                stack.extend(obj.values())
            elif isinstance(obj, list):
                stack.extend(obj)


def scan(path, headers, query, body, mimetype):
    """Only digests and channel names leave this function."""
    found = {}

    def check(text, channel):
        for match in MARKER.finditer(text):
            key = digest(match[0])
            if len(found) < MAX_CANDIDATES or key in found:
                found.setdefault(key, set()).add(channel)

    check(path, "path")
    for _, value in headers:
        check(value, "header")
    for _, value in query:
        check(value, "query")
    if body and (b"mh_" in body or b"%" in body or b"\\" in body or b"\x00" in body):
        for value in body_strings(body, mimetype):
            check(value, "body")
    return found


def activate(db, event_id, found, at):
    if not found:
        return []
    placeholders = ",".join("?" for _ in found)
    rows = db.execute(f"""SELECT id,digest FROM honeytokens
        WHERE digest IN ({placeholders}) AND exposed <= ? AND expires > ?
        AND revoked IS NULL""", (*found, at, at)).fetchall()
    hits = []
    for token_id, key in rows:
        channels = sorted(found[key])
        inserted = db.execute("""INSERT OR IGNORE INTO honeytoken_events
            (token_id,event_id,activated,evidence) VALUES (?,?,?,?)""",
            (token_id, event_id, at, json.dumps(channels)))
        if inserted.rowcount:
            db.execute("""UPDATE honeytokens SET activations=activations+1,
                first_activation=min(coalesce(first_activation,?),?),
                last_activation=max(coalesce(last_activation,?),?) WHERE id=?""",
                (at, at, at, at, token_id))
        hits.append(dict(id=token_id, channels=channels))
    return hits


def capacity(db, now):
    # Only called for the opt-in public fixture, inside its write transaction.
    for start, limit in ((now - 60, 60), (0, 10000)):
        if db.execute("""SELECT 1 FROM honeytokens WHERE origin_event IS NOT NULL
                       AND created >= ? LIMIT 1 OFFSET ?""", (start, limit - 1)).fetchone():
            return False
    return True


def for_event(db, event_id):
    result = []
    for row in db.execute("SELECT id FROM honeytokens WHERE origin_event=?", (event_id,)):
        result.append(dict(id=row[0], action="exposed"))
    for row in db.execute("SELECT token_id,evidence FROM honeytoken_events WHERE event_id=?", (event_id,)):
        result.append(dict(id=row[0], action="activated", channels=json.loads(row[1])))
    return result


PUBLIC = """id, kind, label, created, expires, exposed, revoked, location, origin_session,
            origin_event, activations, first_activation, last_activation,
            CASE WHEN revoked IS NOT NULL THEN 'revoked'
                 WHEN expires<=:now THEN 'expired'
                 WHEN activations>0 THEN 'triggered'
                 WHEN exposed IS NOT NULL THEN 'exposed'
                 ELSE 'created' END AS state"""


def registry(db, now, start, filters, page):
    from .queries import paginate, PAGE_SIZE

    params = dict(now=now, start=start, q=filters.get("q","").strip().lower(),
                  state=filters.get("status",""), kind=filters.get("kind",""))
    source = f"""FROM (SELECT {PUBLIC} FROM honeytokens)
        WHERE (created >= :start OR exposed >= :start OR last_activation >= :start
               OR revoked >= :start OR (expires BETWEEN :start AND :now))
        AND (:state='' OR state=:state) AND (:kind='' OR kind=:kind)
        AND (:q='' OR instr(id,:q) OR instr(lower(label),:q) OR instr(lower(location),:q))"""
    stats = dict(db.execute(f"""SELECT count(*) AS generated, count(exposed) AS exposed,
        count(first_activation) AS triggered, coalesce(sum(activations),0) AS activations
        {source}""", params).fetchone())
    paging = paginate(stats["generated"], page)
    params.update(limit=PAGE_SIZE, offset=PAGE_SIZE*(paging["page"]-1))
    order = {"oldest":"created", "hits":"activations DESC"}.get(filters.get("sort"), "created DESC")
    rows = db.execute(f"SELECT * {source} ORDER BY {order},id LIMIT :limit OFFSET :offset", params)
    return dict(**paging, stats=stats, tokens=[dict(row) for row in rows])


def detail(db, token_id, now):
    row = db.execute(f"SELECT {PUBLIC} FROM honeytokens WHERE id=:id",
                     dict(id=token_id, now=now)).fetchone()
    if not row:
        return None
    result = dict(row)
    result["sessions"] = [r[0] for r in db.execute("""SELECT DISTINCT s.session_id
        FROM honeytoken_events h JOIN session_events s USING(event_id)
        WHERE h.token_id=? ORDER BY s.session_id LIMIT 100""", (token_id,))]
    result["actors"] = [r[0] for r in db.execute("""SELECT actor_id FROM actor_sessions
        WHERE session_id=? UNION SELECT m.actor_id FROM honeytoken_events h
        JOIN session_events se USING(event_id) JOIN actor_sessions m USING(session_id)
        WHERE h.token_id=? LIMIT 100""",(result["origin_session"],token_id))]
    return result


def timeline(db, token_id, page):
    from .queries import paginate, PAGE_SIZE

    row = db.execute("SELECT activations FROM honeytokens WHERE id=?", (token_id,)).fetchone()
    if not row:
        return None
    count = db.execute("SELECT count(*) FROM honeytoken_events WHERE token_id=?", (token_id,)).fetchone()[0]
    paging = paginate(count, page)
    rows = db.execute("""SELECT h.event_id,h.activated,h.evidence,e.ip,e.method,e.path,
            e.status,t.client_ip,s.session_id FROM honeytoken_events h
            JOIN events e ON h.event_id=e.id
            LEFT JOIN http_telemetry t ON t.event_id=e.id
            LEFT JOIN session_events s ON s.event_id=e.id
            WHERE h.token_id=? ORDER BY h.activated DESC,h.event_id DESC LIMIT ? OFFSET ?""",
            (token_id, PAGE_SIZE, (paging["page"]-1)*PAGE_SIZE))
    events = [dict(r) for r in rows]
    for event in events:
        event["channels"] = json.loads(event.pop("evidence"))
    return dict(**paging, events=events)
