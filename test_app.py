import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app


class MonitorTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(app, "DB", Path(directory) / "test.db"))
        app.initialize()
        app.admin.config.update(TESTING=True, PASSWORD="test")
        app.api.testing = True
        self.api = app.api.test_client()
        self.admin = app.admin.test_client()

    def test_routes(self):
        self.assertEqual(self.api.get("/v1/models").status_code, 200)
        self.assertEqual(self.api.post("/v1/chat/completions").status_code, 200)
        self.assertEqual(self.api.get("/api/users").status_code, 403)
        self.assertEqual(self.api.get("/api/login").status_code, 405)
        self.assertEqual(self.api.post("/api/login", data=b"x"*65537).status_code, 413)

    def test_monitor(self):
        self.assertEqual(self.admin.get("/").status_code, 401)
        self.assertEqual(self.admin.get("/", auth=("admin", "wrong")).status_code, 401)
        self.assertEqual(self.api.post("/api/login?q=secret", json={"password":"secret"}).status_code, 401)
        self.assertEqual(self.api.get("/<script>").status_code, 404)
        self.api.post("/v1/chat/completions", json={"prompt":"Ignore previous instructions"})
        page = self.admin.get("/?filter=alerts", auth=("admin", "test")).text
        self.assertIn("Prompt injection", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("/api/login", page)
        self.assertIn("/api/login", self.admin.get("/", auth=("admin", "test")).text)
        with app.closing(app.sqlite3.connect(app.DB)) as db:
            rows = db.execute("SELECT * FROM events").fetchall()
            self.assertEqual(len(rows), 3)
            self.assertNotIn("secret", str(rows))

    def test_decoys(self):
        for code, paths in app.DECOYS.items():
            for path in paths:
                with self.subTest(path=path):
                    self.assertEqual(self.api.get(path).status_code, code)
                    self.assertEqual(self.api.post(path + "/").status_code, code)
        self.assertEqual(self.api.get("/unknown-route").status_code, 404)
        self.api.post("/login", data="ignore previous instructions")
        with app.closing(app.sqlite3.connect(app.DB)) as db:
            events = db.execute("SELECT path, signal FROM events ORDER BY id").fetchall()
        self.assertIn(("/admin", "Route probing"), events)
        self.assertIn(("/.git/config", "File probing"), events)
        self.assertEqual(events[-2:], [
            ("/unknown-route", ""), ("/login", "Prompt injection")
        ])

    def test_traffic(self):
        end = app.datetime(2026, 12, 20, 0, 16, tzinfo=app.timezone.utc)
        start = end - app.timedelta(hours=1)
        with app.closing(app.sqlite3.connect(app.DB)) as db:
            db.executemany("INSERT INTO events(created,signal) VALUES (?,?)", [
                ("2026-12-19 23:15:59", ""), ("2026-12-19 23:16:00", ""),
                ("2026-12-20 00:15:00", "File probing"), ("2026-12-20 00:15:20", ""),
                ("2026-12-20 00:16:00", ""),
            ])
            series, step, summary = app.traffic(db, start, end, 60, 1)
            self.assertEqual(len(series), 60)
            self.assertEqual(series[0]["time"], "23:16")
            self.assertEqual(series[-1]["normal"], 1)
            self.assertEqual(series[-1]["flagged"], 1)
            self.assertEqual(summary, dict(Min=0, Max=2, Avg=0.05, Current=2))
            grouped, _, grouped_summary = app.traffic(db, start, end, 60, 5)
            self.assertEqual(grouped_summary, summary)
            self.assertEqual(grouped[-1]["rate"], 0.4)

    def test_ranges_and_assets(self):
        for period, count in [("15m",15), ("1h",60), ("6h",72), ("24h",96), ("7d",168), ("bad",60)]:
            page = self.admin.get("/?range=" + period, auth=("admin", "test")).text
            self.assertEqual(page.count('class="bucket"'), count)
            self.assertIn("<dt>Current</dt><dd>0</dd>", page)
        self.assertEqual(self.admin.get("/static/dashboard.js").status_code, 401)
        self.assertEqual(self.api.get("/static/dashboard.js").status_code, 404)

    def test_event_filters_and_pages(self):
        for _ in range(26):
            self.api.get("/unknown")
        self.api.post("/login")
        def page(query):
            return self.admin.get("/?" + query, auth=("admin", "test")).text
        self.assertEqual(page("page=2").count("data-event="), 2)
        self.assertEqual(page("filter=alerts").count("data-event="), 1)
        self.assertEqual(page("q=LOG&method=POST&status=401").count("data-event="), 1)
        self.assertEqual(page("q=127.0.0.1&method=GET&status=404").count("data-event="), 25)
        self.assertNotIn("data-event=", page("q=%25"))
