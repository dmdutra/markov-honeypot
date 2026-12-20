"""Versioned, address-independent features over a bounded ordered session window."""

import itertools
import json
import math
import os
from collections import Counter
from dataclasses import dataclass
from difflib import SequenceMatcher
from statistics import mean, median, pvariance

RULES = {
    "credential discovery": [".env", "/.git", "secret", "credential", "config", "backup"],
    "authentication interaction": ["login", "signin", "oauth", "auth", "token"],
    "API discovery": ["docs", "swagger", "openapi", "schema", "graphql"],
    "access control testing": ["admin", "private", "permission", "restricted"],
    "resource enumeration": ["users", "items", "list", ":id", "models"],
    "reconnaissance": ["robots.txt", "sitemap", "health", "status", "metrics", "version"],
}
TOKEN = "honeytoken interaction"
UNKNOWN = "unknown activity"
STATES = (*RULES, TOKEN, UNKNOWN)


@dataclass(frozen=True)
class Policy:
    minimum: int = 6
    window: int = 256
    threshold: float = 0.8
    markov: bool = True
    rules: str = "{}"
    comparisons: int = 32

    def __post_init__(self):
        if not (
            4 <= self.minimum <= self.window <= 512
            and 0 <= self.threshold <= 1
            and 1 <= self.comparisons <= 100
        ):
            raise ValueError("Invalid behavioral analysis settings")
        overrides = json.loads(self.rules)
        if not isinstance(overrides, dict) or any(
            key not in RULES
            or not isinstance(values, list)
            or len(values) > 32
            or any(not isinstance(term, str) or not 1 <= len(term) <= 100 for term in values)
            for key, values in overrides.items()
        ):
            raise ValueError("Invalid ACTION_RULES")

    @classmethod
    def load(cls):
        return cls(
            int(os.getenv("BEHAVIOR_MIN_EVENTS", "6")),
            int(os.getenv("BEHAVIOR_WINDOW", "256")),
            float(os.getenv("BEHAVIOR_THRESHOLD", "0.8")),
            os.getenv("MARKOV_ENABLED", "1") == "1",
            os.getenv("ACTION_RULES", "{}"),
            int(os.getenv("BEHAVIOR_CANDIDATES", "32")),
        )


def action(event, rules):
    if event["token"]:
        return TOKEN
    path = event["endpoint"].lower()
    for category, terms in rules.items():
        if any(term.lower() in path for term in terms):
            return category
    return UNKNOWN


def transitions(sequence):
    return Counter(itertools.pairwise(sequence))


def matrix(sequence):
    counts = transitions(sequence)
    result = {}
    for source in sorted(set(sequence[:-1])):
        total = sum(counts[source, target] for target in STATES)
        result[source] = {
            target: round((counts[source, target] + 0.1) / (total + 0.1 * len(STATES)), 6)
            for target in STATES
        }
    return result


def extract(events, policy):
    rules = {**RULES, **json.loads(policy.rules)}
    n = len(events)
    times = [item["at"] for item in events]
    gaps = [b - a for a, b in itertools.pairwise(times)]
    endpoints = [item["endpoint"] for item in events]
    sequence = [action(item, rules) for item in events]
    duration = times[-1] - times[0] if n else 0
    ready = n >= policy.minimum
    pairs = transitions(endpoints)
    return {
        "version": "behavior-v1",
        "sample_size": n,
        "minimum": policy.minimum,
        "status": "eligible" if ready else "insufficient data",
        "duration": duration,
        "requests_per_second": n / duration if duration else None,
        "mean_interval": mean(gaps) if gaps else None,
        "median_interval": median(gaps) if gaps else None,
        "interval_variance": pvariance(gaps) if gaps else None,
        "intervals": [round(g, 4) for g in gaps],
        "unique_endpoints": len(set(endpoints)),
        "endpoints": sorted(set(endpoints)),
        "endpoint_diversity": len(set(endpoints)) / n if n else 0,
        "repeated_ratio": (n - len(set(endpoints))) / n if n else 0,
        "methods": dict(Counter(item["method"] for item in events)),
        "statuses": dict(Counter(str(item["status"]) for item in events)),
        "endpoint_transitions": [[a, b, count] for (a, b), count in sorted(pairs.items())],
        "actions": sequence,
        "counts": dict(Counter(sequence)),
        "documentation": sequence.count("API discovery"),
        "authentication": sequence.count("authentication interaction"),
        "honeytokens": sequence.count(TOKEN),
        "markov_enabled": policy.markov,
        "matrix": matrix(sequence) if ready and policy.markov else {},
    }


def cosine(a, b):
    norm = math.sqrt(sum(x * x for x in a.values()) * sum(y * y for y in b.values()))
    return sum(x * b.get(k, 0) for k, x in a.items()) / norm if norm else 0.0


def similarity(a, b):
    if a["status"] != "eligible" or b["status"] != "eligible":
        return None
    left, right = set(a["endpoints"]), set(b["endpoints"])
    scores = {
        "jaccard": len(left & right) / max(1, len(left | right)),
        "cosine": cosine(a["counts"], b["counts"]),
        "sequence": SequenceMatcher(None, a["actions"], b["actions"], autojunk=False).ratio(),
    }
    if a["matrix"] and b["matrix"]:

        def flatten(m):
            return {(s, t): v for s, row in m.items() for t, v in row.items()}

        scores["transition"] = cosine(flatten(a["matrix"]), flatten(b["matrix"]))
    scores["score"] = mean(scores.values())
    return {k: round(v, 4) for k, v in scores.items()}
