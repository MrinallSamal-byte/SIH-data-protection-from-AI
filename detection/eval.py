#!/usr/bin/env python
"""
eval.py — measure detection quality on a labeled set.
Prints precision, recall, FPR, and F1 over positive+negative samples.
Exit 1 if FPR > 20% (developer would disable the tool).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection.app.crown import detect_crown
from detection.app.pii import detect_pii
from detection.app.secrets import detect_secrets
from detection.app.similarity import add_to_corpus, clear_corpus, detect_similar
from detection.corpus.sample import PROTECTED_SNIPPET, RENAMED_SNIPPET

# Seed the corpus
clear_corpus()
add_to_corpus("corpus/sample::risk_score", PROTECTED_SNIPPET)

REACT = """\
import React from 'react';
function Button({ label, onClick }) {
  return <button onClick={onClick}>{label}</button>;
}
export default Button;
"""

PKG_JSON = '{"name":"my-app","version":"1.0.0","dependencies":{"react":"^18.0.0","lodash":"^4.17.21"}}'

GREET_FN = "def greet(name):\n    return f'Hello, {name}!'"

SQL = "SELECT id, name FROM users WHERE active = true LIMIT 100;"

PROSE = "The project deadline has been moved to next quarter due to scope changes."

# (text, is_sensitive, hint)
LABELED: list[tuple[str, bool, str]] = [
    # ── Positives ──────────────────────────────────────────────────────────────
    ("AWS key: AKIAIOSFODNN7EXAMPLE", True, "SECRET_AWS_ACCESS_KEY"),
    ("export GH_TOKEN=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789012", True, "SECRET_GITHUB_TOKEN"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA", True, "SECRET_PEM_KEY"),
    ("Contact alice@example.com for access", True, "PII_EMAIL"),
    ("My SSN is 491-22-8903", True, "PII_SSN"),
    ("Card: 4532015112830366", True, "PII_CREDIT_CARD"),
    ("Employee EMP-987654 filed a report.", True, "PII_EMP_ID"),
    ("Reach the PROJECT_PHOENIX team on Slack.", True, "CROWN_JEWEL"),
    (PROTECTED_SNIPPET, True, "PROPRIETARY_CODE_EXACT"),
    (RENAMED_SNIPPET, True, "PROPRIETARY_CODE_RENAMED"),
    # ── Negatives ──────────────────────────────────────────────────────────────
    (REACT, False, "generic_react"),
    (PKG_JSON, False, "generic_package_json"),
    (GREET_FN, False, "generic_python_fn"),
    (SQL, False, "generic_sql"),
    (PROSE, False, "generic_prose"),
]


def classify(text: str) -> bool:
    return bool(detect_crown(text) or detect_secrets(text) or detect_pii(text) or detect_similar(text))


print("Detection eval\n" + "-" * 60)
tp = fp = tn = fn = 0
for text, expected, hint in LABELED:
    got = classify(text)
    if got and expected:
        tp += 1
        label = "TP"
    elif got and not expected:
        fp += 1
        label = "FP"
    elif not got and not expected:
        tn += 1
        label = "TN"
    else:
        fn += 1
        label = "FN"
    mark = "ok" if got == expected else "XX"
    snippet = text[:55].replace("\n", " ")
    print(f"  {mark} [{label}] {hint:<30} {snippet!r}")

total = tp + fp + tn + fn
precision = tp / (tp + fp) if (tp + fp) else 0.0
recall = tp / (tp + fn) if (tp + fn) else 0.0
fpr = fp / (fp + tn) if (fp + tn) else 0.0
f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

print(f"\n{'-'*60}")
print(f"  n={total}  TP={tp}  FP={fp}  TN={tn}  FN={fn}")
print(f"  Precision : {precision:.2%}")
print(f"  Recall    : {recall:.2%}")
print(f"  FPR       : {fpr:.2%}")
print(f"  F1        : {f1:.2%}")

if fpr > 0.20:
    print("\nFAIL: FPR > 20% — developers will disable this tool")
    sys.exit(1)
else:
    print("\nPASS: FPR acceptable")
