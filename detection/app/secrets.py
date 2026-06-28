import math
import os
import re

from .models import Finding

_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "HIGH"),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b"), "HIGH"),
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
        if any(s <= m.start() < e for s, e in flagged):
            continue
        ent = _entropy(m.group())
        if ent > _ENTROPY_THRESHOLD:
            score = min(1.0, (ent - _ENTROPY_THRESHOLD) / 2.0)
            findings.append(
                Finding(type="SECRET_HIGH_ENTROPY", span=(m.start(), m.end()), score=score, severity="MEDIUM")
            )
    return findings
