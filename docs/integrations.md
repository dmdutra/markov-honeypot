# Local exports and optional integrations

**System → Integrations** provides local downloads, cumulative notification
status and a searchable external event inventory. No third-party service
or extra Python package is needed. Notification delivery and ingestion
are independently disabled by default. Use the administrative port on
loopback or inside a private TLS boundary. Do not publish it via the API
Ingress. Use separate random secrets of at least 32 bytes. Keep credentials
out of source control, Helm values, command histories and SQLite.

## Exports

GET /api/intelligence/exports/{dataset}.{format} requires the existing
dashboard Basic authentication. Formats are json, jsonl and csv. Datasets
are events, sessions, fingerprints, behavior, actors, activations,
detections and external. For example, curl prompts for the admin password:

```sh
umask 077
curl --fail --user admin \
  'http://127.0.0.1:8081/api/intelligence/exports/sessions.jsonl?limit=1000&offset=0' \
  --output sessions.jsonl
```

Downloads are all-time snapshots taken per request. They ignore the UI
time filter. Default page size is 1,000 and maximum is 5,000. Follow
X-Next-Offset while present. Concurrent writes or cleanup can change
offsets between downloads. CSV guards formula prefixes. The schema uses
explicit column lists, no header values, bodies, query strings, actor
notes, raw token values, secret keys or webhook URLs. Event paths are
sanitized again and omitted for legacy events without telemetry. IPs,
sanitized paths, identifiers and external labels can remain sensitive.
Protect downloaded files. GET /api/intelligence/detections returns the
same paginated event explorer as /events restricted to flagged requests.
Automation indicators are exported separately in behavior.

## Authenticated ingestion

Only the admin process should receive EXTERNAL_INGEST_KEY. If absent or
shorter than 32 bytes, POST /api/intelligence/external-events returns 404.
With ingestion enabled send application/json and an Authorization Bearer
header containing that key. This key authorizes ingestion only. It cannot
read the dashboard or perform analyst actions. Basic authentication cannot
ingest. The public API has no ingestion handler.

Example payload with synthetic data:

```json
{
  "source": "lab",
  "external_id": "obs-17",
  "category": "policy.alert",
  "observed": "2025-01-02T13:30:00Z",
  "ip": "192.0.2.5",
  "severity": "medium"
}
```

The first four fields are required. Use short non-secret identifiers up
to 96 ASCII characters with letters, digits, period, colon, underscore
or hyphen, starting with a letter or digit. Timestamps must have a zone
and be between the Unix epoch and five minutes in the future. IP must
be IPv4 or IPv6. Severity is unknown, informational, low, medium, high or
critical. Unknown fields are rejected. No URLs are followed. The admin
body limit is 4096 bytes. Up to 120 new records may be accepted in a
rolling minute. Apply connection and request limits at the private edge.
A new source/external_id pair returns 201, duplicates return 200 with
accepted=false. A full budget returns 429. Inspect with Basic-authenticated
GET on the same path using q, page and range. These events stay separate
from honeypot traffic and do not generate sessions, actors or webhooks.

## Outbound notifications

Set these variables on the worker only. Use exact endpoints you control.
Avoid sharing a signing key across unrelated trust domains.

| Variable | Default | Meaning |
| --- | --- | --- |
| WEBHOOK_URLS | [] | JSON array of up to eight fixed HTTPS destinations |
| WEBHOOK_SECRET | unset | Shared HMAC signing secret, required when destinations exist |
| WEBHOOK_TIMEOUT | 3 | Socket timeout in seconds, 0.1 through 10 |
| WEBHOOK_MAX_ATTEMPTS | 3 | Attempt budget including initial delivery, 1 through 10 |
| WEBHOOK_PER_MINUTE | 10 | Per-destination rate ceiling, 1 through 600 |

The worker validates configuration on each batch. Invalid configuration
must be fixed before processing can resume. An empty destination list
disables queuing and delivery. The sender uses standard HTTPS certificate
verification, no redirects and no environment proxies. Only configured
URLs are used. Restrict DNS and HTTPS egress at the network layer too.
Use a separate network policy or worker deployment if process-level
network separation is required. Pod containers share a network namespace.
Do not use real endpoints in tests.

Notifications contain a stable id, type and creation time, plus only
the relevant IDs and numeric score or risk. The four types are
session.high_risk (risk at least 70), honeytoken.activated,
actor.created (automatic candidates) and behavior.matched (configured
similarity threshold). Messages are deduplicated per destination and
session, token/event, actor or ordered session pair respectively. A
worker processing a backlog can emit alerts about older events.

Verify X-Markov-Signature against the exact HTTP body bytes:

```python
import hmac
import time

def valid_signature(key, headers, body):
    stamp = headers.get("X-Markov-Timestamp", "")
    if not stamp.isascii() or not stamp.isdigit() or len(stamp) > 12:
        return False
    if abs(time.time() - int(stamp)) > 300:
        return False
    expected = hmac.digest(key, stamp.encode() + b"." + body, "sha256").hex()
    return hmac.compare_digest(("sha256=" + expected).encode(),
                               headers.get("X-Markov-Signature", "").encode())
```

The receiver must deduplicate IDs, validate timestamps and return a 2xx
status. Timeouts and other statuses trigger bounded exponential backoff.
The worker attempts at most one message per destination per batch. It
reserves a 60-second lease before network I/O. A crash after receipt
can cause redelivery. DNS delays and slow receivers may delay analysis.
Capture remains independent. Removing a URL pauses its pending messages.
Restoring that exact URL may resume delivery. The dashboard shows retained
pending, delivered and failed counts across all destinations.

## Deployment and maintenance

The additive migration creates external_events, webhook_outbox and
webhook_rate. Helm references optional existing Secrets by name:

```yaml
integrations:
  ingestSecret: markov-ingest
  webhookSecret: markov-notifications
worker:
  env:
    WEBHOOK_MAX_ATTEMPTS: "3"
    WEBHOOK_PER_MINUTE: "10"
```

The first Secret supplies EXTERNAL_INGEST_KEY to the admin container.
The second is a dedicated worker-only Secret containing WEBHOOK_URLS
and WEBHOOK_SECRET. The public container receives neither. A worker
launched with Docker --network none can only process offline data.

[Back up SQLite](telemetry.md) first. To delete a batch of historical data
explicitly, stop writers and the worker, then run from the project root:

```sh
RETENTION_DAYS=90 RETENTION_BATCH=100 .venv/bin/python app.py prune
```

No automatic deletion runs. Set a positive day count and a batch size
of 1–1,000 (default 100). Each call removes up to ten whole expired
sessions including linked analytics, recalculates surviving signature
dates and drains up to one batch per table of older unlinked events,
external records, audit entries, webhook messages (including pending),
inactive unreferenced tokens and orphaned actors. An old session with
many events may cascade many membership rows. Process any backlog first.
Honeytoken lifetime counters may exceed retained activation history.
Repeat until counts reach zero. Deleting notification history removes
its deduplication memory. SQLite may reuse freed pages without reducing
file size. Monitor disk usage and configure a volume quota. Never commit
the database, secrets or exports.
