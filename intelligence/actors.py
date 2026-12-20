"""Direct session relationships and analyst-controlled actor membership."""

import json
from ipaddress import ip_network
from time import time
from uuid import uuid4

REVIEWS = ("pending", "reviewed", "false_positive")


def anchors(db, session):
    # Match only configured pseudonymous identifiers and registry-confirmed tokens.
    result = {
        ("identifier", value)
        for key, value in json.loads(session["identifiers"]).items()
        if not key.startswith("$") and isinstance(value, str) and value.startswith("hmac-sha256:")
    }
    result.update(
        ("honeytoken", r[0])
        for r in db.execute(
            """
        SELECT id FROM honeytokens WHERE origin_session=?
        UNION SELECT h.token_id FROM honeytoken_events h JOIN session_events se USING(event_id)
        WHERE se.session_id=? LIMIT 100""",
            (session["id"], session["id"]),
        )
    )
    return result


def network(address):
    try:
        return ip_network(f"{address}/{64 if ':' in address else 24}", strict=False)
    except (TypeError, ValueError):
        return None


def evidence(a, b, shared, scores, threshold):
    reasons = []
    strength = 0
    if any(k == "honeytoken" for k, _ in shared):
        strength = 85
        reasons.append("Shared synthetic marker")
    if any(k == "identifier" for k, _ in shared):
        strength = max(strength, 80)
        reasons.append("Shared configured HMAC identifier")
    match = scores and scores["score"] >= threshold
    if match:
        strength = max(strength, 40)
        reasons.append("Behavioral similarity above threshold")
    if not strength:
        return None
    if a["http"] and a["http"] == b["http"]:
        strength += 5
        reasons.append("Matching HTTP signature")
    if network(a["client"]) and network(a["client"]) == network(b["client"]):
        strength += 5
        reasons.append("Shared network prefix")
    if abs(a["last_seen"] - b["last_seen"]) <= 3600:
        strength += 5
        reasons.append("Observed within one hour")
    return {
        "score": min(100, strength),
        "reasons": reasons,
        "behavior": scores,
        "tokens": sorted(v for k, v in shared if k == "honeytoken"),
        "threshold": threshold,
    }


def audit(db, actor, action, data):
    db.execute(
        """INSERT INTO audit_events(actor_id,created,action,details)
                  VALUES (?,?,?,?)""",
        (actor, time(), action, json.dumps(data)),
    )


def create(db, sid):
    actor = uuid4().hex
    db.execute("INSERT INTO threat_actors(id,name) VALUES (?,?)", (actor, "Candidate " + actor[:8]))
    db.execute("INSERT INTO actor_sessions VALUES (?,?)", (sid, actor))
    audit(db, actor, "created", {"session": sid})
    return actor


def ensure_candidate(db, sid):
    if not db.execute("SELECT 1 FROM actor_sessions WHERE session_id=?", (sid,)).fetchone():
        return create(db, sid)


def edit(db, actor, data):
    db.execute("BEGIN IMMEDIATE")
    current = db.execute(
        "SELECT * FROM threat_actors WHERE id=? AND archived=0", (actor,)
    ).fetchone()
    if not current:
        raise ValueError("Actor unavailable")
    action = data.get("action")
    if action == "review":
        name = data.get("name", current["name"])
        notes = data.get("notes", current["notes"])
        status = data.get("status", current["review"])
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > 80
            or not isinstance(notes, str)
            or len(notes) > 1500
            or status not in REVIEWS
        ):
            raise ValueError("Invalid name, notes or review status")
        db.execute(
            "UPDATE threat_actors SET name=?,notes=?,review=? WHERE id=?",
            (name.strip(), notes, status, actor),
        )
        audit(
            db,
            actor,
            action,
            {"name": name.strip(), "status": status, "notes_changed": notes != current["notes"]},
        )
    elif action == "merge":
        source = data.get("source")
        if (
            not isinstance(source, str)
            or source == actor
            or not db.execute(
                "SELECT 1 FROM threat_actors WHERE id=? AND archived=0", (source,)
            ).fetchone()
        ):
            raise ValueError("Select a different active actor")
        count = db.execute(
            "UPDATE actor_sessions SET actor_id=? WHERE actor_id=?", (actor, source)
        ).rowcount
        db.execute("UPDATE threat_actors SET archived=1 WHERE id=?", (source,))
        audit(db, actor, "merged", {"source": source, "sessions": count})
        audit(db, source, "archived", {"target": actor})
    elif action == "split":
        sid = data.get("session_id")
        count = db.execute(
            "SELECT count(*) FROM actor_sessions WHERE actor_id=?", (actor,)
        ).fetchone()[0]
        if (
            count < 2
            or not isinstance(sid, str)
            or not db.execute(
                "DELETE FROM actor_sessions WHERE actor_id=? AND session_id=?", (actor, sid)
            ).rowcount
        ):
            raise ValueError("Select a member of a multi-session actor")
        target = create(db, sid)
        audit(db, actor, "split", {"session": sid, "target": target})
        audit(db, target, "split from", {"source": actor})
        return target
    else:
        raise ValueError("Unknown review action")
    return actor
