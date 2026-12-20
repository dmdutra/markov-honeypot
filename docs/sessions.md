# Attack Sessions

## Run locally

Start the API and dashboard as described in the README. From the repository
root, run a third process with access to the same instance directory.

```sh
.venv/bin/python app.py worker
```

For a single bounded batch use `.venv/bin/python app.py process-once`.
The continuous worker finishes the current assignment on SIGINT or SIGTERM.
The API continues recording when the worker is down. On restart the worker
resumes outstanding work. Monitor disk usage and pending/failed counts.
There is no automatic eviction of raw events or queued work.

Open **Intelligence → Attack Sessions** on the private dashboard. The time
range selects sessions overlapping the window. Counts and durations cover
whole sessions. Average duration excludes time after the last request.
Pending and failed counts cover the entire queue. Select a session for its
profile, risk breakdown and chronological timeline. Expand a request for
the recorded decision and sanitized headers. An assigned event in Recent
Events links back to its session. The open investigation remains a snapshot
while the table refreshes.

## Correlation rules v1

Sessions represent hypotheses. Different people behind the same proxy may
use identical HTTP clients. A changing header list may split a single
client's activity. These assignments do not establish malicious intent.

* Use the trusted client address derived during collection, falling back
  to the peer. Require the same address and instance for every match.
  Cross-IP association belongs to the future actor milestone.
* Use receipt time in UTC, falling back to the event timestamp. Each
  candidate must fit the inactivity and maximum duration limits. Session
  status moves from active to idle to closed on the stored deadlines,
  calculated at read time even if the worker stops. Equality with a
  timeout closes the window. A late event may extend an earlier timeline
  within these bounds. Existing sessions are never merged by a late event.
* The address/instance and time checks contribute two points together.
  A matching nonempty User-Agent, header name signature and HTTP signature
  contribute one combined point. A recent consecutive request and repeated
  endpoint each contribute one additional point. Support-only matches
  require the complete client profile regardless of score.
* Matching configured HMAC identifiers give five points within the same
  address, instance and lifetime. A different or missing identifier set
  blocks a match. User-Agent changes are permitted with strong evidence.
  Only explicitly selected HMAC fields qualify. The worker never needs
  the HMAC key. An internal session-bound token ID has the same treatment
  when present. See [Honeytokens](honeytokens.md) for placement and reuse.
* If no candidate qualifies, multiple qualify or more than 64 candidates
  overlap the lookup window, create a new session. Scores are rule points,
  not probabilities. The timeline records reasons, decision and threshold.
* Risk is capped at 100 and adds ten points per flagged request plus ten
  per distinct detector category. A response status alone contributes no
  risk. A weak classification can accumulate points on repeated requests.

## Configuration

Set these environment variables on the worker. Restart it to change policy.
Existing assignments are preserved. Deadline changes apply as sessions
receive new events. Use consistent settings on all workers.

| Variable | Default | Meaning |
| --- | --- | --- |
| SESSION_IDLE_SECONDS | 60 | Idle after this many seconds, default reduced for short timeouts |
| SESSION_TIMEOUT_SECONDS | 900 | Close after inactivity |
| SESSION_MAX_SECONDS | 86400 | Maximum session age |
| SESSION_THRESHOLD | 3 | Minimum rule points, 3 through 5 |
| SESSION_ID_HEADERS | empty | Comma-separated header names with explicit HMAC collection |
| WORKER_INTERVAL_SECONDS | 2 | Wait between batches, 0.1 through 3600 |
| WORKER_BATCH_SIZE | 100 | Maximum attempts per batch, 1 through 1000 |
| WORKER_MAX_ATTEMPTS | 3 | Quarantine malformed jobs after this many attempts, 1 through 20 |

Require positive idle < inactivity timeout <= maximum age <= one year.
To correlate a stable lab identifier, configure the API with
`HEADER_POLICIES='{"x-lab-session":"hmac"}'` and provide
`TELEMETRY_HMAC_KEY` via a protected secret. Set
`SESSION_ID_HEADERS=x-lab-session` on the worker. Changing the key
breaks subsequent matches. Avoid using shared identifiers as strong signals.

## Storage and operations

Initialization adds attack_sessions, session_events (including correlation
evidence), session_jobs and intelligence_migrations. A trigger queues each
new http_telemetry row in its original transaction. First initialization
queues existing telemetry once. Older events without telemetry remain
visible in the event explorer and are excluded from session reconstruction.

The worker uses one short SQLite write transaction per event. The event
primary key enforces one membership. Successful jobs are removed atomically.
Malformed jobs store an exception class and attempt count. Operational
database errors are retried on the next interval. After correcting a failed
record, stop the worker and use a parameterized update on session_jobs to
reset failed and attempts to zero for that event ID. A manually requeued
assigned event does not change counters. Do not delete individual event
rows by hand. Cached session totals would become inconsistent. See the
[backup and recovery guide](telemetry.md) before maintenance.

## Private API

The dashboard's authentication also protects these read-only routes.
All lists use 25 rows per page.

* GET /api/intelligence/sessions supports page, range (15m, 1h, 6h,
  24h, 7d), q, ip, ua, fingerprint, status (active, idle, closed),
  min_risk, max_risk and sort (newest, oldest, requests, risk).
  General search matches the latest profile. Dedicated User-Agent and
  fingerprint filters include previous observations.
* GET /api/intelligence/sessions/{id} returns profile, distributions,
  distinct normalized endpoint count and risk evidence. Lists of distinct
  IPs, agents, signatures and token IDs show up to 100 values each.
* GET /api/intelligence/sessions/{id}/events?page=1 returns the timeline,
  sorted by receipt time then event ID. Resolve event IDs through
  GET /api/intelligence/events/{id} for sanitized headers.

## Docker and Helm

Use the same volume and image as the API. No published port is needed.

```sh
docker run -d --name markov-worker --network none --read-only --tmpfs /tmp \
  --cap-drop ALL -v markov-events:/app/instance --entrypoint python \
  markov-honeypot:local app.py worker
```

Helm runs the worker in the same Pod by default. Rebuild and publish
the current image with a new tag before upgrading. Set worker.enabled
to false to manage processing separately. Example values:

```yaml
worker:
  enabled: true
  env:
    SESSION_TIMEOUT_SECONDS: "900"
    SESSION_ID_HEADERS: x-lab-session
    WORKER_BATCH_SIZE: "50"
```
