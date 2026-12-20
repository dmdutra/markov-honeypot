"""Descriptive automation indicators. Never used to flag requests or set risk."""

import itertools
from collections import Counter
from math import sqrt


def classify(profile, events):
    n = profile["sample_size"]
    result = {
        "version": "automation-v1",
        "sample_size": n,
        "classification": "Unknown",
        "score": 0,
        "supporting": [],
        "contradictory": [],
    }
    if profile["status"] != "eligible":
        result["contradictory"].append("Insufficient samples")
        return result

    actions = profile["actions"]
    seen = set()
    discoveries = responses = changes = 0
    for i, event in enumerate(events):
        endpoint = event["endpoint"]
        if i and endpoint not in seen:
            previous = events[i - 1]["status"]
            responses += previous in (401, 403, 404, 405, 429)
            discoveries += actions[i - 1] == "API discovery" and 200 <= previous < 300
            changes += actions[i] != actions[i - 1]
        seen.add(endpoint)
    distinct = len(set(actions) - {"unknown activity"})
    average = profile["mean_interval"]
    cv = sqrt(profile["interval_variance"]) / average if average else None
    regular = cv is not None and cv <= 0.12
    fast = 0 < profile["median_interval"] <= 0.5
    repeated = max(Counter(itertools.pairwise(actions)).values(), default=0) >= 3
    broad = profile["endpoint_diversity"] >= 0.7
    token = profile["honeytokens"] > 0
    docs = profile["documentation"] > 0
    pivot = responses >= 2 and changes >= 2
    varied = cv is not None and cv >= 0.35

    for matched, weight, reason in [
        (regular, 30, "Regular request intervals"),
        (fast, 25, "Median interval at most 0.5 seconds"),
        (repeated, 10, "A category transition repeated at least three times"),
        (broad, 10, "Broad endpoint exploration"),
        (pivot, 10, "New paths after multiple HTTP refusals or misses"),
        (docs, 5, "Discovery endpoint visited"),
        (discoveries > 0, 10, "New path after successful discovery"),
        (distinct >= 4, 10, "At least four known action categories"),
        (token, 15, "Synthetic marker reused"),
        (varied and pivot, 5, "Variable timing during exploration"),
    ]:
        if matched:
            result["supporting"].append(f"+{weight} {reason}")
            result["score"] += weight

    if not (fast or regular):
        result["contradictory"].append("No strong cadence evidence")
    if not broad:
        result["contradictory"].append("Limited endpoint diversity")
    if distinct < 2:
        result["contradictory"].append("Little action diversity")
    if varied:
        result["contradictory"].append("Timing variation is also consistent with manual activity")
    if not token:
        result["contradictory"].append("No synthetic marker reuse")
    result["score"] = min(100, result["score"])
    if (regular or fast) and result["score"] >= 40:
        if pivot and distinct >= 3 and (token or discoveries):
            result["classification"] = "Suspected adaptive automation"
            if token and discoveries and varied and distinct >= 4 and n >= 10:
                result["classification"] = "Suspected AI-assisted activity"
                result["contradictory"].append(
                    "A scripted client can reproduce all these observations"
                )
        elif broad and responses >= 2 and not token:
            result["classification"] = "Suspected traditional scanner"
        else:
            result["classification"] = "Suspected automation"
    return result
