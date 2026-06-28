"""
Admin UI endpoint tests.
"""
import pytest
from fastapi.testclient import TestClient

import gateway.app.audit as _audit_mod
from detection.app.crown import reload_terms, _DEFAULT_TERMS
from detection.app.policy import _ROLE_OVERRIDES, get_role_overrides
from admin.app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_state():
    # Always clear via module attribute so we catch any deque swapped in by importlib.reload
    reload_terms(list(_DEFAULT_TERMS))
    _ROLE_OVERRIDES.clear()
    _audit_mod._events.clear()
    yield
    reload_terms(list(_DEFAULT_TERMS))
    _ROLE_OVERRIDES.clear()
    _audit_mod._events.clear()


def test_dashboard_loads():
    r = client.get("/")
    assert r.status_code == 200
    assert "Crown Jewels" in r.text
    assert "Role Overrides" in r.text


def test_fragment_status():
    r = client.get("/fragment/status")
    assert r.status_code == 200
    assert "chunks indexed" in r.text


def test_fragment_events_empty():
    r = client.get("/fragment/events")
    assert r.status_code == 200
    assert "No events yet" in r.text


def test_fragment_events_shows_entries():
    _audit_mod.log_event(request_id="abc-123", stage="pre", decision="BLOCK",
                          finding_types=["CROWN_JEWEL"], model="gpt-4o")
    r = client.get("/fragment/events")
    assert "BLOCK" in r.text
    assert "CROWN_JEWEL" in r.text


def test_add_crown_term():
    r = client.post("/api/crown", data={"term": "SUPER_SECRET_PROJECT"})
    assert r.status_code == 200
    assert "SUPER_SECRET_PROJECT" in r.text


def test_delete_crown_term():
    client.post("/api/crown", data={"term": "TO_DELETE"})
    r = client.request("DELETE", "/api/crown/TO_DELETE")
    assert r.status_code == 200
    assert "TO_DELETE" not in r.text


def test_add_role_override():
    r = client.post("/api/roles", data={
        "role": "trusted_partner",
        "from_decision": "JUSTIFY",
        "to_decision": "ALLOW",
    })
    assert r.status_code == 200
    assert "trusted_partner" in r.text
    overrides = get_role_overrides()
    assert overrides["trusted_partner"]["JUSTIFY"] == "ALLOW"


def test_delete_role_override():
    client.post("/api/roles", data={
        "role": "r1", "from_decision": "WARN", "to_decision": "ALLOW",
    })
    r = client.request("DELETE", "/api/roles/r1/WARN")
    assert r.status_code == 200
    assert not get_role_overrides().get("r1")


def test_role_override_applied_in_policy():
    """Policy engine applies role override (JUSTIFY -> ALLOW for trusted_partner)."""
    from detection.app.models import Finding
    from detection.app.policy import make_decision, set_role_override
    set_role_override("trusted_partner", "JUSTIFY", "ALLOW")
    findings = [Finding(type="PROPRIETARY_CODE", span=(0, 5), score=0.8, severity="MEDIUM")]
    decision, _ = make_decision(findings, role="trusted_partner")
    assert decision == "ALLOW"


def test_role_override_cannot_downgrade_block():
    """BLOCK from crown jewels is always enforced regardless of role override."""
    from detection.app.models import Finding
    from detection.app.policy import make_decision, set_role_override
    set_role_override("any_role", "BLOCK", "ALLOW")
    findings = [Finding(type="CROWN_JEWEL", span=(0, 5), score=1.0, severity="HIGH")]
    decision, _ = make_decision(findings, role="any_role")
    assert decision == "BLOCK"
