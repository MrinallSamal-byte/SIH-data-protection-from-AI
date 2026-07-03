import math
import os
import re

from .models import Finding

_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "HIGH"),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b"), "HIGH"),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"), "HIGH"),
    ("STRIPE_KEY", re.compile(r"\b[sp]k_live_[0-9a-zA-Z]{24,}\b"), "HIGH"),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "HIGH"),
    ("TWILIO_SID", re.compile(r"\bAC[a-f0-9]{32}\b"), "HIGH"),
    ("SENDGRID_KEY", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), "HIGH"),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "HIGH"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "MEDIUM"),
    ("PEM_KEY", re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----"), "HIGH"),
    (
        "GENERIC_SECRET",
        re.compile(
            r"(?i)(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*['\"]?([A-Za-z0-9+/=_\-]{8,})['\"]?"
        ),
        "MEDIUM",
    ),
]

# pluggable: swap _entropy for a different scorer without touching callers.
# Tunable via env: lower catches more secrets but raises false positives on
# benign high-entropy strings (asset-hash URLs, long base64 blobs).
_ENTROPY_THRESHOLD = float(os.environ.get("SECRET_ENTROPY_THRESHOLD", "4.5"))


def _entropy(s: str) -> float:
    if len(s) < 2:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((count / n) * math.log2(count / n) for count in freq.values())


def detect_secrets(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for name, pat, sev in _PATTERNS:
        for m in pat.finditer(text):
            findings.append(Finding(type=f"SECRET_{name}", span=(m.start(), m.end()), score=1.0, severity=sev))

    flagged = [(f.span[0], f.span[1]) for f in findings]
    for m in re.finditer(r"[A-Za-z0-9+/=_\-]{20,}", text):
        # Skip if this candidate overlaps ANY already-flagged span at all (not
        # just when its start falls inside one) — otherwise a long high-entropy
        # run that starts a few chars before a named match still double-counts.
        if any(m.start() < e and s < m.end() for s, e in flagged):
            continue
        ent = _entropy(m.group())
        if ent > _ENTROPY_THRESHOLD:
            score = min(1.0, (ent - _ENTROPY_THRESHOLD) / 2.0)
            findings.append(
                Finding(type="SECRET_HIGH_ENTROPY", span=(m.start(), m.end()), score=score, severity="MEDIUM")
            )
    return findings
