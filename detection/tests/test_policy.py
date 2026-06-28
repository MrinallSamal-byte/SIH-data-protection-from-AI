from detection.app.models import Finding
from detection.app.policy import make_decision


def _f(ftype: str, severity: str, score: float = 1.0) -> Finding:
    return Finding(type=ftype, span=(0, 10), score=score, severity=severity)


def test_allow_no_findings():
    dec, rmap = make_decision([])
    assert dec == "ALLOW"
    assert rmap == {}


def test_block_on_crown_jewel():
    dec, _ = make_decision([_f("CROWN_JEWEL", "HIGH")])
    assert dec == "BLOCK"


def test_block_on_high_secret():
    dec, _ = make_decision([_f("SECRET_AWS_ACCESS_KEY", "HIGH")])
    assert dec == "BLOCK"


def test_block_on_pem_key():
    dec, _ = make_decision([_f("SECRET_PEM_KEY", "HIGH")])
    assert dec == "BLOCK"


def test_redact_on_pii_email():
    dec, _ = make_decision([_f("PII_EMAIL_ADDRESS", "MEDIUM")], destination="sanctioned")
    assert dec == "REDACT"


def test_redact_on_high_pii():
    dec, _ = make_decision([_f("PII_CREDIT_CARD", "HIGH")], destination="sanctioned")
    # HIGH PII — not a SECRET so doesn't hit BLOCK; hits REDACT via has_pii
    assert dec == "REDACT"


def test_redact_on_medium_secret():
    dec, _ = make_decision([_f("SECRET_HIGH_ENTROPY", "MEDIUM")], destination="sanctioned")
    assert dec == "REDACT"


def test_external_destination_escalates_redact_to_block():
    # A public-AI destination can't redact in-line, so REDACT must escalate to BLOCK.
    dec, _ = make_decision([_f("PII_EMAIL_ADDRESS", "MEDIUM")], destination="external")
    assert dec == "BLOCK"


def test_role_override_cannot_weaken_redact():
    from detection.app.policy import set_role_override, remove_role_override
    set_role_override("contractor", "REDACT", "ALLOW")
    try:
        dec, _ = make_decision([_f("PII_US_SSN", "HIGH")], destination="sanctioned", role="contractor")
        assert dec == "REDACT", "PII redaction must not be downgradable to ALLOW by a role"
    finally:
        remove_role_override("contractor", "REDACT")


def test_justify_on_proprietary():
    # PROPRIETARY_CODE is MEDIUM severity but NOT a SECRET — falls to JUSTIFY
    dec, _ = make_decision([_f("PROPRIETARY_CODE", "MEDIUM")])
    assert dec == "JUSTIFY"


def test_warn_on_low_severity():
    dec, _ = make_decision([_f("UNKNOWN_DETECTOR", "LOW")])
    assert dec == "WARN"


def test_block_beats_redact():
    findings = [_f("SECRET_AWS_ACCESS_KEY", "HIGH"), _f("PII_EMAIL_ADDRESS", "MEDIUM")]
    dec, _ = make_decision(findings)
    assert dec == "BLOCK"


def test_redact_beats_justify():
    findings = [_f("PII_EMAIL_ADDRESS", "MEDIUM"), _f("PROPRIETARY_CODE", "MEDIUM")]
    dec, _ = make_decision(findings, destination="sanctioned")
    assert dec == "REDACT"
