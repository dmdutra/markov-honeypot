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

    def test_request_history(self):
        now = app.datetime(2026, 12, 20, 0, 15, 34, tzinfo=app.timezone.utc)
        with app.closing(app.sqlite3.connect(app.DB)) as db:
            db.executemany("INSERT INTO events(created) VALUES (?)", [
                ("2026-12-19 23:15:59",), ("2026-12-19 23:16:00",),
                ("2026-12-20 00:15:00",), ("2026-12-20 00:15:20",),
            ])
            history = app.request_history(db, now)
        self.assertEqual(len(history), 60)
        self.assertEqual(history[:2], [("23:16", 1), ("23:17", 0)])
        self.assertEqual(history[-1], ("00:15", 2))
        page = self.admin.get("/", auth=("admin", "test")).text
        self.assertEqual(page.count('class="bucket"'), 60)
        self.assertEqual(page.count("<dd>0</dd>"), 3)

    def test_chart_summary(self):
        history = [("00:00", 3)] * 58 + [("00:58", 123), ("00:59", 12)]
        with patch.object(app, "request_history", return_value=history):
            page = self.admin.get("/", auth=("admin", "test")).text
        self.assertIn("<dt>Min</dt><dd>3</dd>", page)
        self.assertIn("<dt>Max</dt><dd>123</dd>", page)
        self.assertIn("<dt>Current</dt><dd>12</dd>", page)
        self.assertIn('title="00:58 UTC · 123 requests"', page)
