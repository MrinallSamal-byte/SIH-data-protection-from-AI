from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer

from .models import Finding

# Custom recognizer for org-specific employee ID format (EMP-XXXXXX)
_emp_recognizer = PatternRecognizer(
    supported_entity="EMP_ID",
    patterns=[Pattern("EMP_ID", r"\bEMP-\d{6}\b", 0.9)],
)

_analyzer = AnalyzerEngine()
_analyzer.registry.add_recognizer(_emp_recognizer)

_SEVERITY: dict[str, str] = {
    "CREDIT_CARD": "HIGH",
    "US_SSN": "HIGH",
    "US_BANK_NUMBER": "HIGH",
    "IBAN_CODE": "HIGH",
    "PERSON": "MEDIUM",
    "EMAIL_ADDRESS": "MEDIUM",
    "PHONE_NUMBER": "MEDIUM",
    "EMP_ID": "MEDIUM",
    "LOCATION": "LOW",
    "DATE_TIME": "LOW",
}

# recall-weighted thresholds: lower for high-severity entities
_THRESHOLDS: dict[str, float] = {
    "CREDIT_CARD": 0.5,
    "US_SSN": 0.4,
    "US_BANK_NUMBER": 0.5,
    "PERSON": 0.7,
    "EMAIL_ADDRESS": 0.8,
    "PHONE_NUMBER": 0.35,  # PhoneRecognizer scores 0.4 without rich context
    "EMP_ID": 0.8,
}


# DATE_TIME and URL create too much noise for prompt DLP (e.g. "next quarter", "https://docs.example.com")
_SKIP_ENTITIES = {"DATE_TIME", "URL"}


def detect_pii(text: str) -> list[Finding]:
    results = _analyzer.analyze(text=text, language="en")
    findings: list[Finding] = []
    for r in results:
        if r.entity_type in _SKIP_ENTITIES:
            continue
        threshold = _THRESHOLDS.get(r.entity_type, 0.5)
        if r.score < threshold:
            continue
        sev = _SEVERITY.get(r.entity_type, "LOW")
        findings.append(
            Finding(type=f"PII_{r.entity_type}", span=(r.start, r.end), score=r.score, severity=sev)
        )
    return findings
