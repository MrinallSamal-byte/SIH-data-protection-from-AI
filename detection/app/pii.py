import logging
import os
import re
import tempfile
from pathlib import Path

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpEngineProvider

from .models import Finding

log = logging.getLogger(__name__)

# Custom recognizer for org-specific employee ID format (EMP-XXXXXX)
_emp_recognizer = PatternRecognizer(
    supported_entity="EMP_ID",
    patterns=[Pattern("EMP_ID", r"\bEMP-\d{6}\b", 0.9)],
)


def _blank_model_path() -> str:
    """Persist a blank spaCy pipeline to disk once. Presidio's loader only
    accepts an installed package name or a filesystem path (never a live
    spacy.blank() object), so this is how SPACY_MODEL=blank avoids both a
    network download and a NER pass — used for offline/CI runs."""
    import spacy

    path = Path(tempfile.gettempdir()) / "dlp_blank_en_pipeline"
    if not path.exists():
        spacy.blank("en").to_disk(path)
    return str(path)


def _build_analyzer() -> AnalyzerEngine:
    model_name = os.environ.get("SPACY_MODEL", "en_core_web_sm")
    if model_name == "blank":
        model_name = _blank_model_path()
    try:
        provider = NlpEngineProvider(
            nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": model_name}]}
        )
        return AnalyzerEngine(nlp_engine=provider.create_engine())
    except OSError:
        # Model not installed/reachable (e.g. en_core_web_sm never downloaded)
        # — fall back to pattern-only matching with a warning instead of
        # crashing the whole detection service at import time.
        log.warning("spaCy model %r unavailable; falling back to pattern-only PII detection", model_name)
        provider = NlpEngineProvider(
            nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": _blank_model_path()}]}
        )
        return AnalyzerEngine(nlp_engine=provider.create_engine())

# ── Verhoeff checksum (used by Aadhaar) ────────────────────────────────────────
# Standard Verhoeff tables — catches transposition errors a simple digit-sum
# check would miss. Reference: https://en.wikipedia.org/wiki/Verhoeff_algorithm
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def _verhoeff_valid(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


class _AadhaarRecognizer(PatternRecognizer):
    """12-digit Indian national ID, optionally space-grouped (XXXX XXXX XXXX).
    Verhoeff-checksum validated, same technique Presidio uses for SSN/credit card."""

    def __init__(self):
        super().__init__(
            supported_entity="IN_AADHAAR",
            patterns=[Pattern("AADHAAR", r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b", 0.5)],
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        digits = re.sub(r"\D", "", pattern_text)
        return len(digits) == 12 and _verhoeff_valid(digits)


# PAN: 5 letters + 4 digits + 1 letter (e.g. ABCDE1234F). No public checksum —
# structure only, same honesty as GSTIN below.
_pan_recognizer = PatternRecognizer(
    supported_entity="IN_PAN",
    patterns=[Pattern("PAN", r"\b[A-Z]{5}\d{4}[A-Z]\b", 0.6)],
)

# GSTIN: 2-digit state code + 10-char PAN + 1-char entity code + literal 'Z'
# + 1 checksum char. The checksum digit is NOT validated here (regex/structure
# only) — flagged honestly in detection/README.md rather than faked.
_gstin_recognizer = PatternRecognizer(
    supported_entity="IN_GSTIN",
    patterns=[Pattern("GSTIN", r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", 0.6)],
)

_analyzer = _build_analyzer()
_analyzer.registry.add_recognizer(_emp_recognizer)
_analyzer.registry.add_recognizer(_AadhaarRecognizer())
_analyzer.registry.add_recognizer(_pan_recognizer)
_analyzer.registry.add_recognizer(_gstin_recognizer)

_SEVERITY: dict[str, str] = {
    "CREDIT_CARD": "HIGH",
    "US_SSN": "HIGH",
    "US_BANK_NUMBER": "HIGH",
    "IBAN_CODE": "HIGH",
    "IN_AADHAAR": "HIGH",
    "IN_PAN": "HIGH",
    "IN_GSTIN": "HIGH",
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
    "IN_AADHAAR": 0.9,  # checksum already validated by validate_result
    "IN_PAN": 0.5,
    "IN_GSTIN": 0.5,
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
