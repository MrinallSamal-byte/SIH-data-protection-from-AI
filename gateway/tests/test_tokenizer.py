"""
Tokenizer tests — stability, reversibility, format, and audit-safety.
These are the "reverse-mapping" tests called out in the spec.
"""
import pytest
from gateway.app.tokenizer import redact, unmask, get_mapping, _store


def _finding(ftype: str, start: int, end: int) -> dict:
    return {"type": ftype, "span": [start, end], "score": 1.0, "severity": "HIGH"}


@pytest.fixture(autouse=True)
def clear_store():
    _store.clear()
    yield
    _store.clear()


# ── Stability (same input → same token) ───────────────────────────────────────

def test_same_value_same_token():
    # Same value in same position → two different requests must produce identical tokens
    text = "Contact alice@example.com for support"
    r1 = redact(text, [_finding("PII_EMAIL_ADDRESS", 8, 25)], "req-stab-1")
    r2 = redact(text, [_finding("PII_EMAIL_ADDRESS", 8, 25)], "req-stab-2")
    assert r1 == r2, "Same email must produce same token (HMAC stable)"
    assert "alice@example.com" not in r1


# ── Reversibility ─────────────────────────────────────────────────────────────

def test_unmask_restores_single_entity():
    text = "My key is AKIAIOSFODNN7EXAMPLE use it carefully"
    redacted = redact(text, [_finding("SECRET_AWS_ACCESS_KEY", 10, 30)], "req-a")
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    restored = unmask(redacted, "req-a")
    assert "AKIAIOSFODNN7EXAMPLE" in restored


def test_unmask_multiple_entities():
    text = "User alice@example.com with SSN 491-22-8903"
    findings = [
        _finding("PII_EMAIL_ADDRESS", 5, 22),
        _finding("PII_US_SSN", 32, 43),
    ]
    redacted = redact(text, findings, "req-b")
    assert "alice@example.com" not in redacted
    assert "491-22-8903" not in redacted
    restored = unmask(redacted, "req-b")
    assert "alice@example.com" in restored
    assert "491-22-8903" in restored


def test_unmask_multiple_occurrences():
    text = "alice@example.com and then alice@example.com again"
    # Span only covers first occurrence; second occurrence is NOT a finding
    redacted = redact(text, [_finding("PII_EMAIL_ADDRESS", 0, 17)], "req-c")
    assert "alice@example.com" not in redacted.split("and")[0]
    # The token → original mapping replaces ALL occurrences in the model response
    model_response = f"I'll email {redacted.split()[0]} back."
    restored = unmask(model_response, "req-c")
    assert "alice@example.com" in restored


def test_overlapping_spans_round_trip():
    """A PROPRIETARY_CODE span (0,len) overlaps PII spans; redaction must still
    produce valid output that unmask restores exactly (regression for the
    offset-shift corruption when findings overlap)."""
    text = "Email alice@example.com about def f(): pass"
    findings = [
        _finding("PII_EMAIL_ADDRESS", 6, 23),
        _finding("PROPRIETARY_CODE", 0, len(text)),  # overlaps the email span
    ]
    redacted = redact(text, findings, "req-overlap")
    assert "alice@example.com" not in redacted
    assert unmask(redacted, "req-overlap") == text


def test_unmask_unknown_request_id_is_noop():
    result = unmask("some text [REDACT_abc12345]", "nonexistent-request")
    assert result == "some text [REDACT_abc12345]"


# ── Format-preserving ─────────────────────────────────────────────────────────

def test_email_token_is_valid_email_format():
    redacted = redact("alice@example.com", [_finding("PII_EMAIL_ADDRESS", 0, 17)], "req-fmt1")
    assert "@dlp.invalid" in redacted


def test_person_token_format():
    redacted = redact("Alice Smith", [_finding("PII_PERSON", 0, 11)], "req-fmt2")
    assert "Person_" in redacted


def test_generic_secret_token_format():
    redacted = redact("AKIAIOSFODNN7EXAMPLE", [_finding("SECRET_AWS_ACCESS_KEY", 0, 20)], "req-fmt3")
    assert "[REDACT_" in redacted


# ── Audit safety ──────────────────────────────────────────────────────────────

def test_mapping_does_not_contain_raw_values_in_keys():
    """Token keys must be opaque tokens, not the original sensitive values."""
    text = "secret: AKIAIOSFODNN7EXAMPLE"
    redact(text, [_finding("SECRET_AWS_ACCESS_KEY", 8, 28)], "req-audit")
    mapping = get_mapping("req-audit")
    for key in mapping:
        assert "AKIA" not in key, "Original value must not appear in mapping key"


def test_ttl_expiry(monkeypatch):
    """Expired token maps should return empty (TTL enforcement)."""
    import time
    from gateway.app import tokenizer as tok
    monkeypatch.setattr(tok, "_TTL", 0)  # expire immediately
    redact("secret: somekey1234567890", [_finding("SECRET_HIGH_ENTROPY", 8, 25)], "req-ttl")
    # Force purge
    tok._purge()
    assert get_mapping("req-ttl") == {}
