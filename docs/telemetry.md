# HTTP telemetry v1

## Collection and storage

The API runs lightweight collection before and after dispatch. Detection
uses the bounded request in memory. The first indicator stays in
`events.signal`; the drawer shows every matching indicator. The original
peer remains in `events.ip` for investigation. The overview shows, counts and filters by the derived client address (source_ip), falling back to the peer for legacy events.
No background process, outbound requests or additional runtime packages
are required.

Startup (`app.initialize()`, including the Helm init container) creates
`http_telemetry(event_id, client_ip, details)` if absent. It adds indexes on
the peer and derived client IP. The event ID is both a primary key and a
cascading foreign key to events. Existing events and timestamps are
untouched. No historical values are inferred. Each write commits both rows
together on a new connection with foreign keys enabled, WAL and a five-second
busy timeout. A persistent SQLite write error logs a generic error and loses
the event without retrying the response. Monitor disk space and errors.

`details` is versioned JSON. It includes an ISO UTC receipt timestamp,
protocol, sanitized host and User-Agent when retained, path normalized for
dot segments, repeated slashes and numeric IDs, query and header inventories,
indicators, byte counts, application duration in milliseconds and instance.
The original event timestamp is still SQLite UTC at insert time. Timing
excludes network delivery and the database write. Byte counts describe
application payloads, excluding headers. For rejected requests the request
size can be the declared Content-Length or null. HEAD reports zero response
bytes. The request path is sanitized and truncated to 180 characters before
normalization. The original peer is distinct from the derived client address.

## Configuration

Set environment variables before starting the public process. Restart after
changes. The local application does not automatically load .env files.
For Helm set `telemetrySecret` to the name of a dedicated Secret containing
only these API environment variables. Never reuse the admin Secret.

| Setting | Default | Meaning |
| --- | --- | --- |
| HONEYPOT_INSTANCE | local | Stable operator-selected instance label, up to 64 characters |
| REQUEST_MAX_BYTES | 65536 | Body limit (413), also applied independently to decoded path and query string (414) |
| HEADER_MAX_BYTES | 16384 | Approximate combined WSGI header size (431) |
| EVENT_MAX_BYTES | 32768 | Serialized event budget, minimum 4096, excluding SQLite overhead |
| TRUSTED_PROXIES | empty | Comma-separated IP networks, no unrestricted /0 |
| HEADER_POLICIES | {} | JSON object mapping case-insensitive header names or the fallback `*` to keep, redact, drop or hmac |
| TELEMETRY_HMAC_KEY | unset | Secret of at least 32 bytes required for hmac |
| FINGERPRINT_HEADERS | user-agent,accept,accept-language,accept-encoding,sec-ch-ua,sec-ch-ua-platform | Stable value subset |
| QUERY_KEEP_FIELDS | empty | Comma-separated non-sensitive query names to retain |
| BODY_KEEP_FIELDS | empty | Comma-separated non-sensitive top-level JSON scalar names to retain |
| ADMIN_PASSWORD | generated locally | Set separately on the private admin server. Required under Gunicorn |

All byte limits have an upper bound of 16 MiB. Keep them small. The event
budget trims optional data starting with selected JSON, query and headers,
then inventories, fingerprints and display fields. A partial record sets
`truncated`. Header values are independently clipped at 512 characters.
Apply connection, request line, header, body, rate and timeout limits at
the server or ingress too. Flask can only inspect requests accepted by WSGI.

Example for a synthetic lab:

```sh
export HONEYPOT_INSTANCE=lab-01
# Optional catch-all for standard and custom headers. Exact names win.
# export HEADER_POLICIES='{"*":"keep","x-internal":"drop"}'
export HEADER_POLICIES='{"x-lab-version":"keep","x-debug":"drop","accept-language":"redact"}'
export FINGERPRINT_HEADERS=user-agent,accept,x-lab-version
export QUERY_KEEP_FIELDS=page,limit
.venv/bin/python app.py api
```

## Privacy and fingerprints

* Header names use lowercase WSGI names. Header count is the number of
  distinct retained names. The standard/custom split uses a local list of
  common HTTP fields. Unknown fields remain discoverable. Multiple values
  stay in arrays when exposed separately. WSGI may combine or transform
  headers. Original order and duplicate wire fields cannot be recovered.
* The default safe list is in `telemetry/headers.py`. Other values are
  redacted. Drop removes the name as well. Credential-like field names
  override keep. Cookies, authorization and API keys are never kept in
  cleartext. HMAC explicitly enables pseudonymous matching over the
  normalized name, a NUL separator and the original value with HMAC-SHA256.
  Use a randomly generated secret held outside the database. Rotation
  breaks future matches. HMACs remain linkable personal data.
* Referer and Origin retain only the HTTP(S) origin without userinfo.
  All query values default to redacted. Body collection is off by default.
  Opt-in retains selected scalar values as text from application/json only.
  Invalid JSON, nested objects, arrays and other content types are skipped.
  No raw body is saved. Redaction is heuristic. Unlabeled secrets embedded
  in paths, parameter names or otherwise allowed free text can still be
  sensitive. Avoid allowing free-form fields and restrict database access.
  Historical data is not retroactively cleaned.
* With PREFER_REAL_IP=1, prefer one valid X-Real-IP from a trusted peer.
  Only enable this when every trusted proxy overwrites this header.
  Otherwise, or when missing or invalid, use X-Forwarded-For.
  Start with the immediate peer,
  then walk right to left while each current hop is trusted. Stop at the
  first untrusted address. A malformed traversed hop falls back to the
  peer. Configure only proxies that append the verified upstream address
  or replace the supplied chain. Other forwarding fields are inventory only.
* Version sha256-v1 uses canonical sorted JSON. One signature covers sorted
  retained names, the other covers protocol and selected stable values with
  normalized whitespace and case. Volatile and protected values are excluded.
  Missing features yield little evidence. These signatures are not proof
  of identity or TLS fingerprints.

## Investigation

On the authenticated admin port, select a row in Recent Events. Expand
HTTP headers or query parameters and copy the sanitized JSON. Requests to
the same paths on the public port never access the administrative handlers.

* GET /api/intelligence/events returns summary rows. Use page (25 per page),
  range (15m, 1h, 6h, 24h, 7d), q (client IP or path), method, status,
  filter=alerts and sort=oldest (default newest first).
* GET /api/intelligence/events/{id} returns the event and telemetry, null
  for older events. Missing IDs return 404.

## Backup and recovery

Keep backups private. Use the SQLite online backup API to include committed
WAL data. Use a new destination file on protected storage.

```sh
umask 077
.venv/bin/python - <<'PY'
import sqlite3
from contextlib import closing
from pathlib import Path
target = Path("instance/backup.sqlite3")
target.touch(mode=0o600, exist_ok=False)
with closing(sqlite3.connect("file:instance/events.sqlite3?mode=ro", uri=True)) as src:
    with closing(sqlite3.connect(target)) as dst:
        src.backup(dst)
        assert dst.execute("PRAGMA integrity_check").fetchone() == ("ok",)
PY
```

Move the backup off the volume. To recover, stop all writers and readers,
archive the entire old directory including WAL and SHM sidecars, restore
the backup as events.sqlite3 in a clean instance directory and restore
ownership. Start the application to apply additive migrations and verify
recent rows. See [batched retention](integrations.md#deployment-and-maintenance). Enforce a disk quota
and monitor volume use. Do not share the database over a network filesystem.
