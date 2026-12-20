# Behavioral profiles, actor hypotheses and automation indicators

Run the existing worker with `.venv/bin/python app.py worker`. For a
bounded batch run `.venv/bin/python app.py process-once`. Processing
does not require an internet connection or additional packages. The
dashboard is read-only except for the authenticated operator actions
described below. Use the admin port over loopback or protected TLS.

## Storage and operation

Back up SQLite as described in [telemetry](telemetry.md) before upgrading.
Startup creates analysis_jobs, behavioral_profiles, session_anchors,
threat_actors, actor_sessions, actor_correlation_evidence and audit_events.
The analysis-v1 migration queues preexisting sessions once. A SQLite
trigger coalesces subsequent session changes into a job for the latest
request count. A worker handles up to WORKER_BATCH_SIZE event assignments
and then up to that many profile jobs. It computes on a read snapshot,
checks the revision again under a short writer lock and commits the
profile, verdict, evidence and acknowledgement together. Concurrent
workers can perform redundant computation but cannot commit a stale
revision twice. No threads start inside Flask.

A profile records the processed revision and sample size. Pending jobs
and jobs with errors are visible on Overview. Invalid samples retry up to
WORKER_MAX_ATTEMPTS. A new event resets the attempt counter. Monitor job
counts and disk use. No automatic retention runs. Profile analysis does
not backfill requests without HTTP telemetry. Protect the database and
backups as sensitive data, including IPs, paths, timestamps and notes.

## Behavioral Fingerprints

Open **Intelligence → Fingerprints** and select a session. Its profile
uses the most recent 256 requests by receipt time then event ID. This
bounds memory for long sessions. Session totals cover the full session.
The behavior-v1 features exclude network and client identity. They include
request count divided by sample duration, mean, median and population
variance of interarrival times, endpoint and adjacent endpoint pair counts,
method and status counts, discovery and authentication interactions, token
reuse and the chronological action sequence. A zero duration has no defined
rate. Diversity is distinct normalized endpoints divided by sample count.
Repeated ratio is its complement.

The first matching category wins. A registry-confirmed activation takes
precedence, then credential discovery, authentication interaction, API
discovery, access control testing, resource enumeration and reconnaissance.
Unmatched requests become unknown activity. Endpoint substrings are
heuristics. Inspect the defaults in intelligence/behavioral.py.

Eligible profiles get a first-order transition matrix by default. For
each observed source, add 0.1 to each of eight destination counts, then
normalize that row. The drawer displays probabilities by source and a
histogram of observed intervals. Short sessions still have basic metrics
but receive no matrix or similarity score.

Similarity is the equal-weight mean of endpoint Jaccard similarity,
cosine similarity of action counts, SequenceMatcher ratio over categorical
actions and cosine similarity of flattened transition matrices when both
exist. Address, User-Agent and absolute time are excluded. The worker
checks recent profiles plus a separate bounded set sharing strong
identifiers. A comparable session can fall outside the window. Links
are recalculated when a profile changes. Scores are not probabilities.

## Threat Actors

The worker creates one candidate for each flagged session. When a shared
marker connects sessions it also includes the exposure session even if
that session was never flagged. Routine automation alone creates no actor.
The actor risk is the highest member-session risk. Overview counts risk
70 and above as high, and activity within the past day as recent. False
positives remain searchable but are excluded from suspected counts and
suggestions.

Only direct session comparisons produce suggestions. A shared honeytoken
contributes 85 points, a configured pseudonymous identifier 80 and a
behavioral match at or above threshold 40. Take the strongest applicable
base. Matching HTTP signatures, shared IPv4 /24 or IPv6 /64 prefixes, and
last observations within one hour add five points each, capped at 100.
These supporting signals never create links alone. Best link is the
highest stored direct score, including internal evidence after a merge.
Credential material and HMAC values are excluded from the evidence API.
Network prefixes can represent many unrelated clients.

Select **Intelligence → Threat Actors** to examine direct evidence,
behavior, signatures, IPs, token activity and recent requests. Review
the evidence before merging. A merge transfers all sessions into the
selected actor and archives the source, preserving the target name,
notes and review status. Splitting moves a single session into a fresh
pending candidate. No algorithm merges actors transitively or reverses
analyst decisions. Changes are transactional and logged with timestamps,
IDs and action details. The audit log uses the application's shared admin
identity. It is not tamper-proof and cannot distinguish operators. Keep
notes free of credentials and personal details. The inspector limits
member sessions, IPs, tokens and signatures to 100 each and shows the
latest 50 events and audit actions, 50 strongest actor links and 25
strongest profile links. For archived records retain a database backup.

## Automation

Automation-v1 describes observed patterns. It cannot establish intent,
prove that a response caused the next action, or distinguish an AI system
from software replaying the same sequence. Findings do not change event
alerts, session risk or actor membership. The score is a capped sum of
visible indicators. Counterevidence is qualitative.

At least the configured sample minimum, a cadence signal and 40 points
are required for a non-Unknown label. Regular timing means an interval
coefficient of variation at most 0.12. Fast timing means a positive median
at most 0.5 seconds. Broad exploration means endpoint diversity at least
0.7. The scanner heuristic combines breadth and new endpoints following
multiple HTTP refusals or misses. Adaptive indicators require multiple
such changes, category changes, diverse actions and discovery followed
by a new path or marker reuse. The optional interpretation “Suspected
AI-assisted activity” additionally requires at least ten requests, four
known categories, timing variation, discovery followed by a new endpoint
and marker reuse. A scripted client can meet every condition. The exact
weights and evidence strings are in intelligence/detection.py.

The synthetic regression suite covers normal browsing, scripted polling,
scanning, manual navigation, adaptive exploration and a marker-aware
script. Two edge cases demonstrate errors. Treating any non-Unknown
result as a positive automation prediction gives four true positives,
two true negatives, one false positive (regular manual repetition) and
one false negative (slow jittered monitor) across eight designed examples.
These are regression fixtures, not estimates of real-world accuracy or
validation of AI attribution. Run with `.venv/bin/python -m pytest -q tests/test_analysis.py`.

## Configuration

Set environment variables on the worker or use Helm worker.env.

| Variable | Default | Meaning |
| --- | --- | --- |
| BEHAVIOR_MIN_EVENTS | 6 | Minimum eligible count, at least 4 |
| BEHAVIOR_WINDOW | 256 | Maximum events per session sample, minimum through 512 |
| BEHAVIOR_CANDIDATES | 32 | Recent and shared-key comparison budgets, each 1–100 |
| BEHAVIOR_THRESHOLD | 0.8 | Suggestion threshold from 0 to 1 |
| MARKOV_ENABLED | 1 | Set to 0 to skip transition matrices |
| ACTION_RULES | {} | JSON mapping existing category names to replacement substring lists |

Example Helm values:

```yaml
worker:
  enabled: true
  env:
    BEHAVIOR_MIN_EVENTS: "8"
    BEHAVIOR_THRESHOLD: "0.85"
    ACTION_RULES: '{"API discovery":["reference","schema","docs"]}'
```

Restart after a change. New analysis jobs use the updated policy.
Historical profiles remain as computed until new activity queues them.
Avoid comparing deployments with inconsistent classification rules.
Rebuild and publish the image under a fresh tag before a Helm upgrade.

## Private API

All endpoints require admin authentication. Inventory pages contain
25 entries and accept page, range, q, status and sort. Select all, 15m,
1h, 6h, 24h or 7d and sort by newest, oldest, requests or risk.

* GET /api/intelligence/overview returns counts by classification and queue health.
* GET /api/intelligence/fingerprints and /api/intelligence/fingerprints/{session_id}
  return behavioral profiles, sample status, verdict and direct comparisons.
* GET /api/intelligence/actors and /api/intelligence/actors/{id} return
  candidates, member sessions, evidence, activity and audit history.
* POST /api/intelligence/actors/{id} requires JSON and the X-CSRF-Token
  header from the authenticated actor list's csrf field. Use action
  review with optional name, notes and status (pending, reviewed,
  false_positive), merge with source (another actor ID), or split with
  session_id. The response includes the resulting actor ID.
* Session details include the current detection and actor ID when available.
  Honeytoken details include linked actors.

The technical fingerprint registry from milestone 04 is independent
of this view. The current actor drawer uses the existing telemetry
signatures. No external system or LLM is contacted.
