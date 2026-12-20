# Sentinel

Local API honeypot built with Python 3.11+, Flask and SQLite.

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

## Generate events

Run any of these examples in a third terminal.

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

The dashboard refreshes every 10 seconds and shows all-time totals and the
latest 100 events matching the selected filter. Each request generates an
event. The first matching rule in `app.py` determines the alert. Rules may
miss attacks or flag legitimate requests. Request bodies are limited to 64 KiB.
The chart shows all requests per UTC minute, including the current partial
minute and the previous 59 minutes. Hover over a bar for its exact count.
Min and Max include idle minutes. Current counts requests since the start
of the current UTC minute.
The Flagged filter applies only to the event table.

The SQLite database at `instance/events.sqlite3` stores the UTC timestamp,
client IP, HTTP method, up to 180 path characters, status code and alert.
Paths may contain sensitive data. Protect the directory and monitor disk
usage. Events never expire automatically.

Both development servers listen on loopback. Keep the dashboard private.
Before exposing the API, configure isolation, a production WSGI server,
rate limits and data retention.

Run tests with `.venv/bin/python -m unittest -v`.
