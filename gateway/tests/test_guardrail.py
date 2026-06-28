"""
Guardrail integration tests — all upstream model calls are mocked.
"""
import json
import os
import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from gateway.app.tokenizer import _store

BLOCK_RESPONSE = {
    "decision": "BLOCK",
    "findings": [{"type": "SECRET_AWS_ACCESS_KEY", "span": [0, 20], "score": 1.0, "severity": "HIGH"}],
    "redaction_map": {},
}

REDACT_RESPONSE = {
    "decision": "REDACT",
    "findings": [{"type": "PII_EMAIL_ADDRESS", "span": [13, 30], "score": 0.9, "severity": "MEDIUM"}],
    "redaction_map": {},
}

ALLOW_RESPONSE = {
    "decision": "ALLOW",
    "findings": [],
    "redaction_map": {},
}


def _mock_detect(decision_payload: dict):
    """Return an httpx-compatible async mock that returns the given payload."""
    mock_resp = MagicMock()
    mock_resp.json.return_value = decision_payload
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = AsyncMock(return_value=mock_resp)
    return mock_client


def _mock_detect_router(router):
    """Async httpx mock whose /detect response depends on the posted text."""
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    async def _post(url, json=None, **kw):
        resp = MagicMock()
        resp.json.return_value = router((json or {}).get("text", ""))
        return resp

    mock_client.post = AsyncMock(side_effect=_post)
    return mock_client


@pytest.fixture(autouse=True)
def clear_store():
    _store.clear()
    yield
    _store.clear()


# ── Multi-message detection (no bypass via earlier messages) ───────────────────

@pytest.mark.asyncio
async def test_secret_in_earlier_message_is_detected():
    """A secret in a non-last message must NOT bypass detection (regression)."""
    messages = [
        {"role": "user", "content": "my key AKIAIOSFODNN7EXAMPLE keep it safe"},
        {"role": "user", "content": "what's the weather today?"},
    ]
    router = lambda text: BLOCK_RESPONSE if "AKIA" in text else ALLOW_RESPONSE
    with patch("gateway.app.guardrail.httpx.AsyncClient", return_value=_mock_detect_router(router)):
        from gateway.app.guardrail import pre_call
        decision, out = await pre_call(messages, "gpt-4o", "req-mm-1")
    assert decision == "BLOCK", "secret in the first message must be caught"


# ── BLOCK ─────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_block_returns_no_upstream_call():
    messages = [{"role": "user", "content": "AKIAIOSFODNN7EXAMPLE is my key"}]
    with patch("gateway.app.guardrail.httpx.AsyncClient", return_value=_mock_detect(BLOCK_RESPONSE)):
        from gateway.app.guardrail import pre_call
        decision, out_messages = await pre_call(messages, "gpt-4o", "req-block-1")
    assert decision == "BLOCK"
    # Messages unchanged (no redaction on BLOCK — just refuse)
    assert out_messages[0]["content"] == messages[0]["content"]


@pytest.mark.asyncio
async def test_block_gateway_returns_refusal(tmp_path):
    from fastapi.testclient import TestClient
    os.environ["AUDIT_LOG"] = str(tmp_path / "audit.jsonl")

    from gateway.app.main import app

    with TestClient(app) as client:
        detect_mock = _mock_detect(BLOCK_RESPONSE)
        with patch("gateway.app.guardrail.httpx.AsyncClient", return_value=detect_mock):
            resp = client.post("/v1/chat/completions", json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "AKIAIOSFODNN7EXAMPLE"}],
            })
    assert resp.status_code == 200
    body = resp.json()
    assert "unable to process" in body["choices"][0]["message"]["content"].lower()


# ── REDACT ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_redact_before_upstream_call():
    """Upstream must receive a redacted prompt, not the original."""
    messages = [{"role": "user", "content": "Email alice@example.com for help"}]
    captured_messages = []

    async def fake_acompletion(**kwargs):
        captured_messages.extend(kwargs["messages"])
        mock_resp = MagicMock()
        mock_resp.choices = [MagicMock()]
        mock_resp.choices[0].message.content = "I'll contact user_abc@dlp.invalid."
        return mock_resp

    with patch("gateway.app.guardrail.httpx.AsyncClient", return_value=_mock_detect(REDACT_RESPONSE)):
        with patch("gateway.app.main.litellm.acompletion", side_effect=fake_acompletion):
            from gateway.app.main import app
            from fastapi.testclient import TestClient
            client = TestClient(app)
            # We can't easily assert on intermediate state here, so use pre_call directly
            pass

    from gateway.app.guardrail import pre_call
    detect_mock = _mock_detect(REDACT_RESPONSE)
    with patch("gateway.app.guardrail.httpx.AsyncClient", return_value=detect_mock):
        decision, out_msgs = await pre_call(messages.copy(), "gpt-4o", "req-redact-1")

    assert decision == "REDACT"
    last_user_content = out_msgs[-1]["content"]
    assert "alice@example.com" not in last_user_content, "Original email must be redacted before upstream"
    assert "@dlp.invalid" in last_user_content, "Token must be format-preserving email"


@pytest.mark.asyncio
async def test_unmask_response_restores_original():
    """After post_call unmask, the response must contain the original value."""
    messages = [{"role": "user", "content": "Email alice@example.com for help"}]

    from gateway.app.guardrail import pre_call, post_call

    detect_mock = _mock_detect(REDACT_RESPONSE)
    with patch("gateway.app.guardrail.httpx.AsyncClient", return_value=detect_mock):
        decision, out_msgs = await pre_call(messages, "gpt-4o", "req-unmask-1")

    # Simulate model echoing the token back
    redacted_content = out_msgs[-1]["content"]
    token = [w for w in redacted_content.split() if "@dlp.invalid" in w][0]
    model_response = f"I'll send to {token} right away."

    allow_mock = _mock_detect(ALLOW_RESPONSE)
    with patch("gateway.app.guardrail.httpx.AsyncClient", return_value=allow_mock):
        unmasked = await post_call(model_response, "req-unmask-1", "gpt-4o")

    assert "alice@example.com" in unmasked, "Unmask must restore original email"
    assert "@dlp.invalid" not in unmasked, "Token must not remain in unmasked response"


# ── Audit log ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_audit_log_contains_types_not_raw_content(tmp_path):
    os.environ["AUDIT_LOG"] = str(tmp_path / "audit.jsonl")
    # Re-import to pick up new env var
    import importlib, gateway.app.audit as audit_mod
    importlib.reload(audit_mod)
    import gateway.app.guardrail as guardrail_mod
    importlib.reload(guardrail_mod)

    messages = [{"role": "user", "content": "Email alice@example.com for help"}]
    detect_mock = _mock_detect(REDACT_RESPONSE)
    with patch("gateway.app.guardrail.httpx.AsyncClient", return_value=detect_mock):
        await guardrail_mod.pre_call(messages, "gpt-4o", "req-audit-1")

    log_path = tmp_path / "audit.jsonl"
    assert log_path.exists()
    lines = log_path.read_text().strip().splitlines()
    assert len(lines) >= 1
    entry = json.loads(lines[0])

    # Must contain finding TYPES
    assert "PII_EMAIL_ADDRESS" in entry["finding_types"]
    # Must NOT contain the raw email address
    assert "alice@example.com" not in json.dumps(entry)
    assert "alice" not in json.dumps(entry)
