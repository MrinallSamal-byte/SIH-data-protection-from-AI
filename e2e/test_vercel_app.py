"""Regression checks for the Vercel ASGI entrypoint."""
from fastapi.testclient import TestClient

from vercel_app.main import app


def test_vercel_entrypoint_healthz():
    client = TestClient(app)
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_vercel_entrypoint_exposes_detection_route():
    client = TestClient(app)
    response = client.post("/detect", json={"text": "hello", "destination": "sanctioned"})
    assert response.status_code == 200
    assert response.json()["decision"] in {"ALLOW", "WARN", "JUSTIFY", "REDACT", "BLOCK"}