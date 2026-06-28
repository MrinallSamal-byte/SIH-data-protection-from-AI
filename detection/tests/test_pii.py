from detection.app.pii import detect_pii


# ── Positives ──────────────────────────────────────────────────────────────────

def test_email_detected():
    results = detect_pii("Contact me at alice@example.com")
    assert any("EMAIL" in f.type for f in results)


def test_credit_card_luhn():
    # 4532015112830366 is a valid Luhn number — Presidio validates Luhn
    results = detect_pii("Card: 4532015112830366")
    assert any("CREDIT_CARD" in f.type for f in results)
    assert any(f.severity == "HIGH" for f in results)


def test_ssn_detected():
    # 123-45-6789 is in Presidio's deny-list; use a non-deny-listed number with context
    results = detect_pii("My SSN is 491-22-8903")
    assert any("SSN" in f.type for f in results)


def test_phone_detected():
    results = detect_pii("Call +1 (555) 867-5309 for support")
    assert any("PHONE" in f.type for f in results)


def test_custom_emp_id():
    results = detect_pii("Employee EMP-123456 filed the request.")
    assert any("EMP_ID" in f.type for f in results)


# ── Negatives ──────────────────────────────────────────────────────────────────

def test_generic_prose_no_pii():
    results = detect_pii("The project deadline is next Friday morning.")
    high_med = [f for f in results if f.severity in ("HIGH", "MEDIUM")]
    assert high_med == [], f"Unexpected PII: {high_med}"


def test_version_not_ssn():
    # "18.2.0" looks like a version, not an SSN/card
    results = detect_pii("React version 18.2.0 was released last year.")
    bad = [f for f in results if "SSN" in f.type or "CREDIT_CARD" in f.type]
    assert bad == [], f"False positive: {bad}"
