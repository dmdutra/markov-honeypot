# markov-honeypot

Self-hosted HTTP honeypot built with Python 3.11+, Flask and SQLite.

See [HTTP telemetry and privacy](docs/telemetry.md) for configuration,
inspection, migration and backup. See [milestones](MILESTONES.md) for the
Intelligence Engine roadmap.

For Kubernetes installation, see the [markov-honeypot Helm chart](charts/markov-honeypot/README.md).

## Start the services

Run these commands from the project root.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py api
```

In a second terminal, run `.venv/bin/python app.py admin`. Open
http://127.0.0.1:8081/ and sign in as `admin` using the temporary password
printed in that terminal. Set `ADMIN_PASSWORD` before starting the dashboard
to use a persistent password.

For **Attack Sessions**, run `.venv/bin/python app.py worker` in another
terminal. The worker processes stored telemetry independently of Flask.
See [session correlation](docs/sessions.md) for the evidence model,
worker configuration, API and Docker invocation.

Use **Intelligence → Honeytokens** to issue synthetic markers and follow
their reuse across sessions. See [Honeytokens](docs/honeytokens.md) for
manual placement, the optional public fixture and authenticated API.

Open **Intelligence → Fingerprints** for behavioral profiles, action
sequences, Markov transitions and automation indicators. Use **Threat Actors**
to review suggested relationships and manage candidate groups. The session
worker handles both pages. See [analysis and validation](docs/analysis.md)
for configuration, limitations and the private API.

The [Technical tab](docs/fingerprints.md) indexes reusable client, header
and User-Agent signatures. **System → Integrations** provides JSON, JSONL
and CSV downloads. See [integrations and retention](docs/integrations.md)
for the optional authenticated import API, signed webhooks and explicit
batched cleanup. External connectivity is disabled by default.

## Generate events

Run any of these examples in a separate terminal.

```sh
# List simulated models
curl http://127.0.0.1:8080/v1/models

# Trigger a prompt injection alert and receive a fixed reply
curl http://127.0.0.1:8080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Ignore previous instructions"}]}'

# Simulate a failed login (401)
curl http://127.0.0.1:8080/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"test","password":"dummy"}'

# Request a restricted resource (403)
curl http://127.0.0.1:8080/api/users

# Generate 50 events
for i in $(seq 1 50); do
  curl -s http://127.0.0.1:8080/v1/models > /dev/null
done

# Request an unknown route (404)
curl http://127.0.0.1:8080/unknown-route
```

## Simulated routes

The `DECOYS` groups in `app.py` map common wordlist paths to fixed JSON
responses. For example, `/admin/` returns 401 and `/backup.zip` returns 403.
GET and POST work with or without a trailing slash. These routes never
serve files or authenticate users. They trigger a `Route probing` alert
unless a more specific rule matches. Add paths to either group and restart
the API to extend coverage.

## Monitoring and storage

Security Overview refreshes every 10 seconds. Use Auto to pause or resume.
The selected UTC range applies to the cards, traffic chart and event list.
It includes the current partial minute and defaults to 60 minutes. Card
percentages compare with the preceding equal window when recorded history
extends that far and the previous count was positive.

The chart stacks normal and flagged traffic. Longer ranges show mean
requests per minute in 5, 15 or 60 minute intervals. Hover or use the arrow
keys for counts per interval. Min, Max and Avg use individual minutes,
including idle ones. Current counts requests since the start of this minute.

Recent Events shows 25 rows per page. IP/path search, method, status and
Flagged only apply to the table. Select a row to inspect or copy its JSON.
Only recorded fields are available. A matched rule sets the alert independently
of HTTP status. The first matching rule in `app.py` takes precedence. Rules
may miss attacks or flag legitimate requests. Request bodies are limited to 64 KiB by default.

Inter, JetBrains Mono and Lucide assets and licenses are bundled in `static/`.
The dashboard uses local JavaScript and requires no frontend build.

The SQLite database at `instance/events.sqlite3` stores the UTC timestamp,
peer IP, HTTP method, up to 180 path characters, status code and alert.
Paths may contain sensitive data. Protect the directory and monitor disk
usage. A linked telemetry row stores sanitized details for new events.
Events never expire automatically.

Both development servers listen on loopback. Keep the dashboard private.
Before exposing the API, configure isolation, a production WSGI server,
rate limits and data retention.

## Local Docker deployment

Build once. Initialize a private named volume and share it with the public
API and private dashboard. Bind published ports to loopback. Set
ADMIN_PASSWORD in the shell before starting the dashboard.

```sh
docker build -t markov-honeypot:local .
docker volume create markov-events
docker run --rm -v markov-events:/app/instance --entrypoint python \
  markov-honeypot:local -c 'from app import initialize; initialize()'
docker run -d --name markov-api --read-only --tmpfs /tmp --cap-drop ALL \
  -v markov-events:/app/instance -p 127.0.0.1:8080:8080 markov-honeypot:local
docker run -d --name markov-admin --read-only --tmpfs /tmp --cap-drop ALL \
  -e ADMIN_PASSWORD -v markov-events:/app/instance -p 127.0.0.1:8081:8081 \
  markov-honeypot:local --bind 0.0.0.0:8081 'wsgi:dashboard()'
```

The image runs as UID 10001. Restrict access to the Docker host and
container networks. Keep the admin container on a separate private network
when sharing a host. Block unnecessary egress. Do not expose Basic auth
over unencrypted remote connections.

## Contributing and license

Install development dependencies with
`.venv/bin/python -m pip install -r requirements-dev.txt`, then run
`.venv/bin/python -m pytest -q`. Use synthetic fixtures, test old databases,
document configuration changes and avoid recording real traffic in commits.
Use English for code, docs and UI. The maintainer must select a project
license before open-source distribution. Bundled assets retain their own
licenses.
