"""
E2E smoke test — exercises the full detection → gateway flow in-process.

All services share the same Python runtime.
httpx.ASGITransport routes gateway → detection without real HTTP servers.
LiteLLM upstream call is mocked (no real LLM needed).
"""
from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

import gateway.app.audit as _audit_mod
from detection.app.crown import reload_terms, _DEFAULT_TERMS
from detection.app.similarity import add_to_corpus, clear_corpus
from detection.corpus.sample import PROTECTED_SNIPPET, RENAMED_SNIPPET

# Route gateway's httpx calls to the in-process detection ASGI app
from detection.app.main import app as _detection_app


class _DetectionTransport(httpx.AsyncClient):
    """Drop-in for httpx.AsyncClient that routes to the detection ASGI app."""
    def __init__(self, **kwargs):
        kwargs.pop("timeout", None)
        super().__init__(
            transport=httpx.ASGITransport(app=_detection_app),
            base_url="http://localhost:8000",
            **kwargs,
        )


@pytest.fixture(autouse=True)
def e2e_state():
    clear_corpus()
    add_to_corpus("corpus/sample::risk_score", PROTECTED_SNIPPET)
    reload_terms(list(_DEFAULT_TERMS))
    _audit_mod._events.clear()
    yield
    clear_corpus()
    _audit_mod._events.clear()


# ── BLOCK: crown jewel ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_crown_jewel_blocked():
    from gateway.app.guardrail import pre_call
    messages = [{"role": "user", "content": "We're integrating PROJECT_PHOENIX today"}]
    with patch("gateway.app.guardrail.httpx.AsyncClient", _DetectionTransport):
        decision, _ = await pre_call(messages, "gpt-4o", "e2e-block-1")
    assert decision == "BLOCK", f"expected BLOCK, got {decision}"


@pytest.mark.asyncio
async def test_high_secret_blocked():
    from gateway.app.guardrail import pre_call
    # AWS key: AKIA + exactly 16 uppercase alphanumeric chars (20 total)
    messages = [{"role": "user", "content": "My AWS key is AKIAIOSFODNN7EXAMPLE"}]
    with patch("gateway.app.guardrail.httpx.AsyncClient", _DetectionTransport):
        decision, _ = await pre_call(messages, "gpt-4o", "e2e-block-2")
    assert decision == "BLOCK", f"expected BLOCK, got {decision}"


# ── REDACT: PII email ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_pii_redacted_before_upstream():
    from gateway.app.guardrail import pre_call
    messages = [{"role": "user", "content": "Send a reminder to alice@example.com"}]
    with patch("gateway.app.guardrail.httpx.AsyncClient", _DetectionTransport):
        decision, out_msgs = await pre_call(messages, "gpt-4o", "e2e-redact-1")
    assert decision == "REDACT"
    redacted = out_msgs[-1]["content"]
    assert "alice@example.com" not in redacted, "Raw email must not reach upstream"
    assert "@dlp.invalid" in redacted, "Format-preserving token must be present"


@pytest.mark.asyncio
async def test_unmask_restores_original_email():
    from gateway.app.guardrail import pre_call, post_call
    messages = [{"role": "user", "content": "Send a reminder to alice@example.com"}]
    with patch("gateway.app.guardrail.httpx.AsyncClient", _DetectionTransport):
        _, out_msgs = await pre_call(messages, "gpt-4o", "e2e-unmask-1")
    redacted = out_msgs[-1]["content"]
    token = next(w.rstrip(".") for w in redacted.split() if "@dlp.invalid" in w)

    # Model echoes the token back
    model_response = f"I'll contact {token} as soon as possible."
    with patch("gateway.app.guardrail.httpx.AsyncClient", _DetectionTransport):
        unmasked = await post_call(model_response, "e2e-unmask-1", "gpt-4o")

    assert "alice@example.com" in unmasked, "Unmask must restore original"
    assert "@dlp.invalid" not in unmasked, "Token must not remain after unmask"


# ── JUSTIFY: proprietary code ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_renamed_proprietary_code_detected():
    """
    RENAMED_SNIPPET must be detected as PROPRIETARY_CODE by the detection service.
    We test the /detect endpoint directly because PII false positives may
    co-occur (REDACT wins in policy), but the proprietary finding must be present.
    """
    transport = httpx.ASGITransport(app=_detection_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost:8000") as client:
        resp = await client.post("/detect", json={"text": RENAMED_SNIPPET})
    result = resp.json()
    finding_types = [f["type"] for f in result["findings"]]
    assert "PROPRIETARY_CODE" in finding_types, (
        f"renamed copy must trigger PROPRIETARY_CODE, got: {finding_types}"
    )


# ── Full gateway HTTP flow ────────────────────────────────────────────────────

def test_gateway_blocks_crown_jewel_via_http():
    """Test the full HTTP interface: gateway returns a refusal on BLOCK."""
    from fastapi.testclient import TestClient
    from gateway.app.main import app as gateway_app

    def _make_client(**kwargs):
        kwargs.pop("timeout", None)
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=_detection_app),
            base_url="http://localhost:8000",
            **kwargs,
        )

    with TestClient(gateway_app) as gw_client:
        with patch("gateway.app.guardrail.httpx.AsyncClient", _DetectionTransport):
            resp = gw_client.post("/v1/chat/completions", json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "deploy PROJECT_PHOENIX now"}],
            })

    assert resp.status_code == 200
    body = resp.json()
    content = body["choices"][0]["message"]["content"].lower()
    assert "unable to process" in content or "sensitive" in content


# ── Audit log: content-safe ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_audit_log_never_contains_raw_content():
    """
    Audit entries must contain finding TYPES but never the raw sensitive strings.
    """
    from gateway.app.guardrail import pre_call
    sensitive_text = "Contact alice@example.com for PROJECT_PHOENIX access"
    messages = [{"role": "user", "content": sensitive_text}]

    with patch("gateway.app.guardrail.httpx.AsyncClient", _DetectionTransport):
        await pre_call(messages, "gpt-4o", "e2e-audit-1")

    events = _audit_mod.get_recent_events(10)
    assert events, "At least one audit event must be logged"

    for entry in events:
        serialized = json.dumps(entry)
        # Raw content must never appear in audit log
        assert "alice@example.com" not in serialized
        assert "PROJECT_PHOENIX" not in serialized
        # Finding types (not values) must be present
        assert "finding_types" in entry
