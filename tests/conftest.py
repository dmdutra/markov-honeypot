"""Never inherit live integration credentials during synthetic tests."""

import pytest


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    for key in ("WEBHOOK_URLS", "WEBHOOK_SECRET", "EXTERNAL_INGEST_KEY", "RETENTION_DAYS"):
        monkeypatch.delenv(key, raising=False)
