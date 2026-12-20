"""Kubernetes initializes the shared database before starting either worker."""
import os

from app import admin, api


def dashboard():
    password = os.environ.get("ADMIN_PASSWORD")
    if not password:
        raise RuntimeError("ADMIN_PASSWORD must be set")
    admin.config["PASSWORD"] = password
    return admin
