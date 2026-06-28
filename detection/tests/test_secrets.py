from detection.app.secrets import detect_secrets


# ── Positives ──────────────────────────────────────────────────────────────────

def test_aws_access_key():
    results = detect_secrets("Use key AKIAIOSFODNN7EXAMPLE to access AWS")
    assert any("AWS_ACCESS_KEY" in f.type for f in results)
    assert any(f.severity == "HIGH" for f in results)


def test_github_token():
    results = detect_secrets("export GH_TOKEN=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789012")
    assert any("GITHUB_TOKEN" in f.type for f in results)
    assert any(f.severity == "HIGH" for f in results)


def test_pem_key():
    results = detect_secrets("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA")
    assert any("PEM_KEY" in f.type for f in results)
    assert any(f.severity == "HIGH" for f in results)


def test_jwt():
    jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    results = detect_secrets(jwt)
    assert any("JWT" in f.type for f in results)


def test_generic_secret_keyword():
    results = detect_secrets("API_KEY=supersecretkey12345678901234")
    assert any(f.type in ("SECRET_GENERIC_SECRET", "SECRET_HIGH_ENTROPY") for f in results)


def test_high_entropy_string():
    # high-entropy base64-ish token that doesn't match any named pattern
    results = detect_secrets("token: aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW")
    assert any("SECRET" in f.type for f in results)


# ── Negatives ──────────────────────────────────────────────────────────────────

def test_plain_prose_no_secret():
    assert detect_secrets("The quick brown fox jumps over the lazy dog.") == []


def test_react_component_no_false_positive():
    code = (
        "import React from 'react';\n"
        "function Button({ label, onClick }) {\n"
        "  return <button onClick={onClick}>{label}</button>;\n"
        "}\nexport default Button;\n"
    )
    results = detect_secrets(code)
    assert results == [], f"False positive on React: {results}"


def test_package_json_no_false_positive():
    code = '{"name":"my-app","version":"1.0.0","dependencies":{"react":"^18.0.0"}}'
    results = detect_secrets(code)
    assert results == [], f"False positive on package.json: {results}"
