"""Session attribution uses observed connections, never an inferred identity."""
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from telemetry.redaction import MASK


@dataclass(frozen=True)
class Settings:
    timeout: int = 900
    maximum: int = 86400
    idle: int = 60
    threshold: int = 3
    identifiers: tuple = ()
    batch: int = 100
    interval: float = 2
    retries: int = 3

    def __post_init__(self):
        if not (0 < self.idle < self.timeout <= self.maximum <= 31536000):
            raise ValueError("Require 0 < idle < timeout <= maximum <= 31536000")
        if not (3 <= self.threshold <= 5 and 1 <= self.batch <= 1000
                and 0.1 <= self.interval <= 3600 and 1 <= self.retries <= 20):
            raise ValueError("Invalid session threshold or worker settings")

    @classmethod
    def load(cls):
        get = os.environ.get
        timeout = int(get("SESSION_TIMEOUT_SECONDS", 900))
        return cls(
            timeout=timeout,
            maximum=int(get("SESSION_MAX_SECONDS", 86400)),
            idle=int(get("SESSION_IDLE_SECONDS", min(60, timeout // 2))),
            threshold=int(get("SESSION_THRESHOLD", 3)),
            identifiers=tuple(k.strip().lower() for k in
                              get("SESSION_ID_HEADERS", "").split(",") if k.strip()),
            batch=int(get("WORKER_BATCH_SIZE", 100)),
            interval=float(get("WORKER_INTERVAL_SECONDS", 2)),
            retries=int(get("WORKER_MAX_ATTEMPTS", 3)),
        )


def observe(row, settings):
    data = json.loads(row["details"])
    at = datetime.fromisoformat(data.get("received_at") or row["created"])
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    headers = data.get("headers", {})
    identifiers = {}
    for name in settings.identifiers:
        values = headers.get(name, [])
        if len(values) == 1 and re.fullmatch("hmac-sha256:[0-9a-f]{64}", values[0]):
            identifiers[name] = values[0]
    fp = data.get("fingerprints", {})
    ua = data.get("user_agent", "")
    if ua == MASK or ua.startswith("hmac-sha256:"):
        ua = ""
    return dict(
        event_id=row["event_id"], at=at.timestamp(), instance=data.get("instance", ""),
        client=data.get("client_ip") or row["ip"], ua=ua,
        names=fp.get("header_names") or "", http=fp.get("http") if fp.get("features") else "",
        identifiers=identifiers, endpoint=data.get("normalized_path") or row["path"],
        indicators=sorted(set(data.get("indicators") or ([row["signal"]] if row["signal"] else []))),
        token=None, origins=set(),
    )


def correlate(obs, candidates, settings):
    """Reject ambiguity rather than choosing the closest lookalike."""
    choices = []
    rejected = set()
    for candidate in candidates:
        first, last = candidate["first_seen"], candidate["last_seen"]
        gap = max(first - obs["at"], obs["at"] - last, 0)
        if (gap >= settings.timeout or
                max(last, obs["at"]) - min(first, obs["at"]) >= settings.maximum):
            rejected.add("Outside session lifetime")
            continue
        prior = json.loads(candidate["identifiers"])
        if prior != obs["identifiers"]:
            rejected.add("Conflicting or missing strong identifiers")
            continue
        same_profile = all(obs[k] and obs[k] == candidate[k] for k in ("ua", "names", "http"))
        evidence = ["Same client IP and instance", "Within inactivity and lifetime limits"]
        # One profile vote, never three votes for overlapping header signals.
        score = 2
        if same_profile:
            evidence.append("Matching User-Agent and both header signatures")
            score += 1
        if obs["origins"]:
            if obs["origins"] != {candidate["id"]}:
                rejected.add("Different honeytoken origin session")
                continue
            evidence.append("Reused a token bound to this session")
            score = 5
        elif prior:
            evidence.append("Same strong identifiers: " + ", ".join(sorted(prior)))
            score = 5
        elif not same_profile:
            rejected.add("Missing or different client profile")
            continue
        if gap <= settings.idle and obs["at"] >= last:
            score = min(5, score + 1)
            evidence.append("Recent consecutive request")
        if candidate["last_endpoint"] == obs["endpoint"] and obs["at"] >= last:
            score = min(5, score + 1)
            evidence.append("Repeated endpoint")
        if score >= settings.threshold:
            choices.append((candidate, dict(decision="joined", reasons=evidence,
                                            score=score, gap_seconds=round(gap, 3))))
        else:
            rejected.add("Below correlation threshold")
    if len(choices) == 1:
        return choices[0]
    if len(choices) > 1:
        rejected = {"Multiple compatible sessions"}
    return None, dict(decision="created", reasons=sorted(rejected) or ["No eligible session"], score=0)


def risk(flagged, categories):
    return min(100, 10 * flagged + 10 * len(categories))
