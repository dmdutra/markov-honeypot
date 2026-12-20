# Intelligence Engine implementation plan

## Baseline

The public Flask app in app.py scans a bounded body and writes one row
per response. SQLite uses WAL and an indexed UTC created column on events
(id, created, ip, method, path, status, signal). A separate loopback Flask
app protects the Jinja dashboard and static assets with Basic authentication.
Vanilla JavaScript refreshes the view and renders event details. Gunicorn
runs the two apps separately. Helm initializes the shared database once.

## Delivery sequence

Each milestone includes additive schema changes, independent domain logic,
authenticated admin endpoints, dashboard views, synthetic Pytest regression
tests, documentation and explicit limits. Preserve public route behavior.
Keep costly analysis off the request path.

1. **HTTP telemetry** — retain events and atomically insert a one-to-one
   detail row. Normalize and redact before storage, validate proxy chains,
   bound collection, fingerprint stable features and inspect details on demand.
2. **Attack sessions** — introduce a bounded standalone worker, durable
   checkpoints, retries, session membership and correlation evidence.
   Test conflicts, parallel ingestion, expiration and replay. Add session
   search, timelines and risk explanations.
3. **Honeytokens** — add a hashed synthetic token registry, exposure and
   activation records, lifecycle controls and operator-controlled destinations.
4. **Technical fingerprints** — index reusable signatures and session links,
   add normalized client profiles and similarity inspection.
5. **Behavior** — extract timing and action features, optional smoothed
   transition matrices and comparisons with sample-size gates.
6. **Actor hypotheses** — persist evidence, suggestions and audited analyst
   corrections with CSRF protection. Avoid weak transitive joins.
7. **Automation indicators** — evaluate explainable versioned heuristics
   against synthetic cohorts and publish error counts without attribution.
8. **Integrations** — redact exports, isolate authenticated external ingestion,
   add optional signed, bounded webhook delivery. Validate offline operation.

Cross-cutting work includes retention, resource budgets, backup and recovery,
deployment isolation and privacy review. No active scanning or remote lookups.

## Milestone 01 delivery

Implemented the additive HTTP telemetry table and indexes, request and
response collection, policy validation, sanitized inspection, two versioned
signatures, authenticated list/detail API and drawer. Regression coverage
includes migration, concurrency, redaction, spoofed proxies and limits.
See [collection limits and privacy](docs/telemetry.md). No historical
backfill, wire-level reconstruction or automatic retention.

## Milestone 02 delivery

Implemented a standalone bounded worker, durable queue and replay-safe
session membership, correlation evidence, lifecycle and risk summaries.
The private explorer supports filters, session details, chronological
timelines and sanitized header inspection. Tests cover migration, retries,
concurrent workers, out-of-order events and conflicting identifiers.
See [Attack Sessions](docs/sessions.md) for limitations.

## Milestone 03 delivery

Implemented the synthetic marker registry, one-time generation, manual
exposure, optional automatic fixture, expiration, revocation, activation
evidence and cross-session links. Tests exercise every type, transaction
rollback, credential redaction, CSRF, concurrent activations and quotas.
See [Honeytokens](docs/honeytokens.md) for scope and deployment limits.
Actor links are available through milestone 06.

## Milestones 05, 06 and 07 delivery

5. Behavioral profiles use bounded samples, timing statistics, configurable
   actions, optional smoothed Markov transitions and four similarity measures.
6. Actor hypotheses expose direct links, evidence, sessions and review
   actions with audited merge, split and false-positive management.
7. Deterministic automation indicators include sample sizes, positive and
   contradictory evidence and controlled synthetic error cases.

See [analysis](docs/analysis.md) for settings, measurements and limitations.
Milestone 04 (standalone technical fingerprint registry) and milestone
08 (integrations) remain planned. Existing telemetry signatures support
the current behavioral and actor views.
