"""
Admin UI endpoint tests.

Admin now talks to detection/gateway/ingestion over real HTTP (not Python
imports), so these tests mock httpx.Client with a tiny in-memory fake that
mimics detection's /internal/* endpoints, gateway's /internal/audit-events,
and ingestion's /status — exercising the same request/response shapes the
real services expose.
"""
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from admin.app.main import app


class _FakeServices:
    def __init__(self):
        self.terms = ["internal-prod-api.company.com", "PROJECT_PHOENIX", "customer_db_prod"]
        self.overrides: dict[str, dict[str, str]] = {}
        self.events: list[dict] = []
        self.chunks = 0

    def handle(self, method: str, url: str, **kwargs):
        parts = urlsplit(url)
        path, query = parts.path, parse_qs(parts.query)

        if path == "/internal/crown-jewels":
            if method == "GET":
                return {"terms": list(self.terms)}
            if method == "PUT":
                self.terms = list(kwargs["json"]["terms"])
                return {"terms": list(self.terms)}
        if path == "/internal/role-overrides":
            if method == "GET":
                return {"overrides": {r: dict(v) for r, v in self.overrides.items()}}
            if method == "POST":
                body = kwargs["json"]
                self.overrides.setdefault(body["role"], {})[body["from_decision"]] = body["to_decision"]
                return {"overrides": {r: dict(v) for r, v in self.overrides.items()}}
        if path.startswith("/internal/role-overrides/") and method == "DELETE":
            _, _, _, role, from_d = path.split("/")
            ov = self.overrides.get(role)
            removed = bool(ov and from_d in ov)
            if removed:
                del ov[from_d]
                if not ov:
                    del self.overrides[role]
            return {"removed": removed, "overrides": {r: dict(v) for r, v in self.overrides.items()}}
        if path == "/internal/audit-events" and method == "GET":
            n = int(query.get("n", ["50"])[0])
            return {"events": list(reversed(self.events))[:n]}
        if path == "/status" and method == "GET":
            return {"total_chunks": self.chunks}
        raise AssertionError(f"unhandled request: {method} {url}")


def _mock_client_for(fake: _FakeServices) -> MagicMock:
    mock_client = MagicMock()
    mock_client.__enter__ = MagicMock(return_value=mock_client)
    mock_client.__exit__ = MagicMock(return_value=False)

    def _request(method, url, headers=None, **kwargs):
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = fake.handle(method, url, **kwargs)
        return resp

    mock_client.request = MagicMock(side_effect=_request)
    return mock_client


@pytest.fixture
def fake_services():
    return _FakeServices()


@pytest.fixture(autouse=True)
def patch_httpx(fake_services):
    with patch("admin.app.main.httpx.Client", return_value=_mock_client_for(fake_services)):
        yield fake_services


@pytest.fixture
def client():
    return TestClient(app)


def test_dashboard_loads(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "Crown Jewels" in r.text
    assert "Role Overrides" in r.text


def test_fragment_status(client, fake_services):
    fake_services.chunks = 7
    r = client.get("/fragment/status")
    assert r.status_code == 200
    assert "7" in r.text
    assert "chunks indexed" in r.text


def test_fragment_events_empty(client):
    r = client.get("/fragment/events")
    assert r.status_code == 200
    assert "No events yet" in r.text


def test_fragment_events_shows_entries(client, fake_services):
    fake_services.events.append({
        "request_id": "abc-123", "stage": "pre", "decision": "BLOCK",
        "finding_types": ["CROWN_JEWEL"],
    })
    r = client.get("/fragment/events")
    assert "BLOCK" in r.text
    assert "CROWN_JEWEL" in r.text


def test_add_crown_term(client):
    r = client.post("/api/crown", data={"term": "SUPER_SECRET_PROJECT"})
    assert r.status_code == 200
    assert "SUPER_SECRET_PROJECT" in r.text


def test_delete_crown_term(client):
    client.post("/api/crown", data={"term": "TO_DELETE"})
    r = client.request("DELETE", "/api/crown/TO_DELETE")
    assert r.status_code == 200
    assert "TO_DELETE" not in r.text


def test_add_role_override(client, fake_services):
    r = client.post("/api/roles", data={
        "role": "trusted_partner",
        "from_decision": "JUSTIFY",
        "to_decision": "ALLOW",
    })
    assert r.status_code == 200
    assert "trusted_partner" in r.text
    assert fake_services.overrides["trusted_partner"]["JUSTIFY"] == "ALLOW"


def test_delete_role_override(client, fake_services):
    client.post("/api/roles", data={
        "role": "r1", "from_decision": "WARN", "to_decision": "ALLOW",
    })
    r = client.request("DELETE", "/api/roles/r1/WARN")
    assert r.status_code == 200
    assert not fake_services.overrides.get("r1")


# ── Auth ──────────────────────────────────────────────────────────────────────

def test_dashboard_open_when_no_admin_credentials_configured(client):
    """Default (dev) behavior: no ADMIN_USERNAME/PASSWORD set -> open access."""
    r = client.get("/")
    assert r.status_code == 200


def test_dashboard_requires_auth_when_configured(client, monkeypatch):
    monkeypatch.setattr("admin.app.main.ADMIN_USERNAME", "admin")
    monkeypatch.setattr("admin.app.main.ADMIN_PASSWORD", "hunter2")
    r = client.get("/")
    assert r.status_code == 401

    r_ok = client.get("/", auth=("admin", "hunter2"))
    assert r_ok.status_code == 200

    r_bad = client.get("/", auth=("admin", "wrong"))
    assert r_bad.status_code == 401


# ── Policy engine regression tests (unrelated to the HTTP boundary above) ─────

def test_role_override_applied_in_policy():
    """Policy engine applies role override (JUSTIFY -> ALLOW for trusted_partner)."""
    from detection.app.models import Finding
    from detection.app.policy import make_decision, set_role_override, remove_role_override
    set_role_override("trusted_partner", "JUSTIFY", "ALLOW")
    try:
        findings = [Finding(type="PROPRIETARY_CODE", span=(0, 5), score=0.8, severity="MEDIUM")]
        decision, _ = make_decision(findings, role="trusted_partner")
        assert decision == "ALLOW"
    finally:
        remove_role_override("trusted_partner", "JUSTIFY")


def test_role_override_cannot_downgrade_block():
    """BLOCK from crown jewels is always enforced regardless of role override."""
    from detection.app.models import Finding
    from detection.app.policy import make_decision, set_role_override, remove_role_override
    set_role_override("any_role", "BLOCK", "ALLOW")
    try:
        findings = [Finding(type="CROWN_JEWEL", span=(0, 5), score=1.0, severity="HIGH")]
        decision, _ = make_decision(findings, role="any_role")
        assert decision == "BLOCK"
    finally:
        remove_role_override("any_role", "BLOCK")


def test_fragment_events_escapes_event_values(client, fake_services):
    fake_services.events.append({
        "request_id": "<script>alert(1)</script>",
        "stage": "<b>pre</b>",
        "decision": "<img src=x onerror=alert(1)>",
        "finding_types": ["<script>bad()</script>"],
    })
    r = client.get("/fragment/events")
    assert r.status_code == 200
    assert "<script>" not in r.text
    assert "<b>pre</b>" not in r.text
    assert "&lt;b&gt;pre&lt;/b&gt;" in r.text
    assert "&lt;script&gt;bad()&lt;/script&gt;" in r.text


def test_crown_fragment_escapes_added_term(client):
    r = client.post("/api/crown", data={"term": "<script>alert(1)</script>"})
    assert r.status_code == 200
    assert "<script>" not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text
