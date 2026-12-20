# Technical fingerprints

Open **Intelligence → Fingerprints → Technical**. The Behavioral tab
still shows session behavior. Technical signatures describe observed HTTP
features. Shared software, proxies or client settings can produce the same
signature for unrelated clients. The application does not infer TLS
characteristics or verify client identity.

## Signatures

The worker computes independent SHA-256 digests over canonical JSON
containing the kind, algorithm version and normalized features. Version
sha256-v1 uses sorted keys, compact separators, sorted values, case folding
and whitespace normalization. Missing data does not generate empty value
profiles. The session correlation algorithm keeps its earlier telemetry
hashes. The registry uses its own versioned, domain-separated IDs.

| Kind | Features |
| --- | --- |
| header_names | Sorted distinct retained WSGI names, including the presence of volatile fields |
| http_client | HTTP protocol, stable header presence and selected normalized header values |
| user_agent | Client string with slash-delimited dotted product versions collapsed to their major number |
| custom | Operator-selected headers retained under the collection policy |

Volatile values such as timestamps, trace and request IDs, nonces and
content length are excluded. Sensitive fields never contribute plaintext
values. An explicitly selected HMAC-protected field can contribute its
pseudonym to a custom signature. Its technical characteristics show only a
protected label. Key rotation changes those signatures. Unknown headers
default to redacted. Allowed public values can appear in technical details.
Treat the registry and source IPs as sensitive.

Example API environment for a synthetic lab:

```sh
export FINGERPRINT_HEADERS=user-agent,accept,accept-encoding,accept-language,sec-ch-ua,sec-ch-ua-platform
export HEADER_POLICIES='{"x-lab-version":"keep"}'
.venv/bin/python app.py api
```

In the separate worker process:

```sh
CUSTOM_FINGERPRINT_HEADERS=x-lab-version .venv/bin/python app.py worker
```

For HMAC, follow the [collection policy](telemetry.md). Only the collector
needs the HMAC key. On Helm use telemetrySecret for the collector settings
and worker.env.CUSTOM_FINGERPRINT_HEADERS for the comma-separated list.

## Storage and API

Startup adds fingerprints, session_fingerprints, fingerprint_peers and
fingerprint_jobs. The technical-v1 migration queues old session events once.
Subsequent assignments queue automatically. Jobs drain in bounded worker
batches. Acknowledgement and aggregate writes commit together. Repeated
worker starts preserve counts. Changing policy affects future work.
Information already dropped or truncated cannot be reconstructed.

* GET /api/intelligence/fingerprints/technical accepts q (signature, session,
  client IP or feature), status (kind), range, page and sort (newest, oldest,
  requests). Pages contain 25 signatures.
* GET /api/intelligence/fingerprints/technical/{id} returns observations,
  first and last seen, characteristics, up to 100 associated sessions,
  their current actor IDs, and up to 100 observed peer IPs.
* The drawer compares up to 100 recent same-kind signatures by Jaccard
  overlap of visible features, excluding HMAC placeholders. It shows up
  to ten positive matches. A high score alone never merges actors.
* GET /api/intelligence/fingerprints and its session detail endpoint
  continue to serve [behavioral profiles](analysis.md).

Both tabs require the private dashboard credentials.
