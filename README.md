# markov-honeypot

A self-hosted HTTP honeypot that simulates API endpoints, records requests
and helps you investigate suspicious activity. It runs locally with Python,
Flask and SQLite. No cloud account or frontend build is required.

## How it works

1. The **API** on port `8080` returns simulated responses and saves sanitized
   request details to SQLite. Detection rules flag suspicious requests.
2. The **worker** groups related requests into sessions, compares client
   fingerprints and uses Markov chains to find recurring sequences of actions.
3. The **dashboard** on port `8081` shows traffic, alerts and session timelines.
   You can also create honeytokens and see when someone reuses them.
   Optional [IPinfo enrichment](docs/ipinfo.md) adds a world map and network details.
   Each successful lookup is cached in SQLite.

The API keeps recording if the worker stops. Analysis resumes when it restarts.
A similarity score or automation alert is a lead for investigation, not proof
of identity or AI use.

## Installation

Choose [Python](#run-with-python) for local development, [Docker](#build-and-run-with-docker)
for containers or [Helm](charts/markov-honeypot/README.md) for Kubernetes.

Clone the repository and run the commands below from the project root.

```sh
git clone https://github.com/dmdutra/markov-honeypot.git markov-honeypot
cd markov-honeypot
```

### Run with Python

Requires Python 3.11 or newer. Install the dependencies once.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Run each command in a separate terminal, from the same directory.

| Service | Command |
| --- | --- |
| API | `.venv/bin/python app.py api` |
| Worker | `.venv/bin/python app.py worker` |
| Dashboard | `.venv/bin/python app.py admin` |

The dashboard prints a temporary password at startup. Set `ADMIN_PASSWORD`
before starting it to use your own password. Press Ctrl+C in each terminal
to stop the services.

### Build and run with Docker

Requires Docker and Bash. To use the published Linux image (AMD64 or ARM64),
replace the build command below with `docker pull ghcr.io/dmdutra/markov-honeypot:main`
and `docker tag ghcr.io/dmdutra/markov-honeypot:main markov-honeypot:local`.

To build from source and initialize the shared database, run the following commands.

```bash
docker build -t markov-honeypot:local .
docker volume create markov-events
docker run --rm -v markov-events:/app/instance --entrypoint python \
  markov-honeypot:local -c 'from app import initialize; initialize()'
```

Start the three containers. Enter a nonempty dashboard password when prompted.

```bash
read -rs -p "Dashboard password: " ADMIN_PASSWORD && echo
export ADMIN_PASSWORD

docker run -d --name markov-api --read-only --tmpfs /tmp --cap-drop ALL \
  -v markov-events:/app/instance -p 127.0.0.1:8080:8080 markov-honeypot:local

docker run -d --name markov-worker --read-only --tmpfs /tmp --cap-drop ALL \
  -v markov-events:/app/instance --network none --entrypoint python \
  markov-honeypot:local app.py worker

docker run -d --name markov-admin --read-only --tmpfs /tmp --cap-drop ALL \
  -v markov-events:/app/instance -p 127.0.0.1:8081:8081 -e ADMIN_PASSWORD \
  markov-honeypot:local --bind 0.0.0.0:8081 'wsgi:dashboard()'
unset ADMIN_PASSWORD
```

Use `docker stop markov-api markov-worker markov-admin` to stop the containers.
Replace `stop` with `start` to resume. The `markov-events` volume keeps the data.

## Verify the installation

Open [the dashboard](http://127.0.0.1:8081/) and sign in as `admin` with
the password from your installation. Send two requests to the API.

```sh
curl -i http://127.0.0.1:8080/v1/models
curl -i http://127.0.0.1:8080/backup.zip
```

Within 10 seconds, **Recent Events** should show a `200` for the simulated
model list and a `403` with a **Route probing** alert for the fake backup.
Select a row to inspect the request.

## Explore the simulated API

Start at `GET /` and follow the JSON links. The public API uses synthetic
records and never grants access to the dashboard.

| Request | Response |
| --- | --- |
| `GET /`, `GET /api`, `GET /api/v1` | API version and resource links |
| `POST /` | Acknowledgment with a unique request ID |
| `GET /health`, `GET /api/v1/status` | Simulated service status |
| `GET /v1/models/atlas-chat` | Model metadata |
| `GET /api/v1/projects` | Projects filtered by active or archived status |
| `GET /api/v1/projects/101` | Project with a link to its tasks |
| `GET /api/v1/projects/101/tasks` | Tasks filtered by open or completed status |
| `GET /api/v1/projects/101/tasks/401` | A single task in that project |
| `GET /api/v1/me`, `GET /api/v1/users/101` | Bearer authentication challenge |

Project and task lists accept `page` (starting at 1), `limit` (1–100)
and `status`. Creating, editing or deleting projects and tasks returns
`401` and leaves the sample data unchanged.

```sh
curl http://127.0.0.1:8080/
curl -i -X POST http://127.0.0.1:8080/
curl 'http://127.0.0.1:8080/api/v1/projects?status=active&limit=1'
curl 'http://127.0.0.1:8080/api/v1/projects/101/tasks?status=open'
```

## Security and data

Keep the dashboard private. The Python servers are for local development.
Before exposing the API, isolate it from real services and apply rate limits.

Raw request bodies are not stored by default. IP addresses and paths can
still contain sensitive information. Protect `instance/events.sqlite3` and
monitor disk usage. Data is retained until you run cleanup.

## Guides

- [Kubernetes installation with Helm](charts/markov-honeypot/README.md)
- [Telemetry, redaction and backups](docs/telemetry.md)
- [Attack sessions](docs/sessions.md) and [honeytokens](docs/honeytokens.md)
- [Technical fingerprints](docs/fingerprints.md) and [behavioral analysis](docs/analysis.md)
- [Exports, webhooks, external events and cleanup](docs/integrations.md)

## Development

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Use synthetic test data and write code, documentation and UI labels in English.
The maintainer has yet to select a project license. Bundled assets retain
their own licenses in `static/`.
