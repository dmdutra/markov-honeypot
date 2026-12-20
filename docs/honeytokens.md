# Honeytokens

Honeytokens are synthetic markers for systems you control. They grant no
access and never cause an outbound request. A hit is evidence of reuse,
not proof of identity or intent. Link previews, testing and monitoring
can all trigger a marker.

## Operator workflow

1. Open **Intelligence → Honeytokens** on the private dashboard. Select
   **Generate token**, a type, a non-secret label and a lifetime.
2. Copy the value immediately. The generation response is the only time
   it is returned. Closing the drawer discards the displayed value. If
   lost, revoke it and create another.
3. Enter a placement label or local path and optionally the originating
   session ID. Choose **Mark exposed** just before placing the marker
   in a decoy you control. The placement field is descriptive only.
   It never writes a file, publishes a route or contacts a destination.
4. A subsequent matching request records **Honeytoken activated** and
   appears in the activation timeline. Select a row for the UTC timestamps,
   source, channels and links to sessions. Run the session worker to
   populate those links. Choose **Revoke token** to stop matching.

The six kinds are api_key, access_token, resource_id, config_value,
canary_url and custom. Custom markers use the non-secret label as a prefix
followed by a random marker. Prefixes start with a letter and accept up to
24 ASCII letters, digits, underscores and hyphens. Arbitrary real secrets
cannot be imported. Canary URLs are root-relative paths under /canary/.
Resolve them only against the operator's public honeypot origin. The
application never derives a destination from HTTP headers. A canary path
returns the ordinary 404 response even when it matches.

## Optional automatic exposure

By default GET /api/config/example returns 404. To test locally, start
the public process with this option instead of the default API command:

```sh
HONEYTOKEN_DECOY=1 .venv/bin/python app.py api
```

In another terminal, run this synthetic local check. The first request
exposes a new configuration marker. The second reuses it in a header.
Neither step requires a real credential.

```sh
.venv/bin/python - <<'PY'
import json
from urllib.request import Request, urlopen
base = "http://127.0.0.1:8080"
with urlopen(base + "/api/config/example", timeout=5) as response:
    marker = json.load(response)["resource"]
with urlopen(Request(base + "/v1/models", headers={"X-Example": marker}), timeout=5) as response:
    print(response.status)
PY
```

The fixture issues a unique marker per successful GET, with no-store
caching. HEAD does not issue one. Registration, exposure and the original
HTTP event commit together. On storage failure the fixture returns 503
without releasing the value. A global cap of 60 automatic exposures per
rolling minute and 10,000 retained fixture records limits issuance. A
full budget returns 429. Expiration and revocation do not free this quota.
Monitor storage and use ingress request limits. The quota does not bound
all HTTP events or operator-created tokens.

HONEYTOKEN_TTL sets the lifetime in seconds from creation, default 604800
(seven days), range 1 to 31536000. Configure it on both API and admin.
The dashboard can override it at creation. Helm values:

```yaml
honeytokens:
  decoyEnabled: false
  ttlSeconds: 604800
```

Deploy a fresh image tag before upgrading. Startup creates the honeytokens
registry and honeytoken_events activation table with indexes and links to
existing event and session IDs. No previous requests are rescanned.

## Matching and privacy

Python secrets generates a 192-bit random marker. SQLite stores its
unique SHA-256 digest and a separate public token ID. The digest is not
returned by the registry API. Keep labels, paths and prefixes non-sensitive.
Do not paste markers into dashboard search, admin labels, production
configuration or third-party tools. Protect reverse proxy logs, browser
history and clipboard contents. Upstream access logs may include paths
and query strings before the application can redact them.

Matching checks the marker portion, including when surrounded by a custom
prefix or a URL. The scanner checks the decoded path, HTTP header values,
query values, JSON string values (including nested arrays and objects) and
URL-encoded form values. It inspects at most 64 distinct candidate markers
per request, within the HTTP collection limits. It does not inspect files,
multipart, encrypted payloads or arbitrary encodings. Normalization by
proxies or WSGI can affect detection. Only exposed, unexpired, unrevoked
markers activate. One token in several fields yields one activation with
a list of channels. Several different tokens can activate in one request.

The session worker resolves automatic exposures to their source session.
A bound marker supports matching within the same client address, instance
and time limits, subject to other strong identifier checks. Reuse from
another address is linked through the token history without joining the
original session. Session assignment is asynchronous. Existing session
links in the dashboard use its seven-day search window. The drawer links to associated actor
hypotheses when available.

## Private API

All routes below require administrator authentication. POST requests
require application/json and the X-CSRF-Token header from the authenticated
registry GET response (csrf field). Refresh that value when it expires.
Keep Basic authentication on loopback or behind authenticated TLS.
The administrative request body limit is 4096 bytes.

| Operation | Endpoint | Input |
| --- | --- | --- |
| Registry | GET /api/intelligence/honeytokens | page, q, status, kind, sort, range |
| Metadata | GET /api/intelligence/honeytokens/{id} | Public token ID |
| Timeline | GET /api/intelligence/honeytokens/{id}/events | page |
| Generate | POST /api/intelligence/honeytokens | kind, label, optional ttl |
| Mark exposed | POST /api/intelligence/honeytokens/{id}/expose | location, optional session_id |
| Revoke | POST /api/intelligence/honeytokens/{id}/revoke | Empty JSON object |

Lists use pages of 25. Registry search covers IDs, labels and locations.
Sort by newest, oldest or hits. The default time range is all. The other
ranges (15m, 1h, 6h, 24h, 7d) select markers with lifecycle activity in
the range. Metrics count the lifetime exposures, triggers and activations
of matching markers, including those later revoked or expired. Revoked
and expired tokens cannot be reactivated. Historical activations remain.
