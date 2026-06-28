# Detection Service

`POST /detect` — the local detection brain for the GenAI DLP system.

## What it does

Chains four detectors, all running locally (no external calls):

| Detector | Method | Catches |
|----------|--------|---------|
| Crown jewels | stdlib regex alternation | Internal hostnames, codenames, customer names |
| Secrets | Named regex patterns + Shannon entropy | AWS keys, GitHub tokens, JWTs, PEM keys, high-entropy strings |
| PII | Microsoft Presidio + custom EMP-ID recognizer | Email, SSN, credit card (Luhn-validated), phone, employee IDs |
| Proprietary code | datasketch MinHash + LSHEnsemble | Partial pastes and renamed copies of indexed corpus |

Policy engine maps `severity × confidence → BLOCK / REDACT / JUSTIFY / WARN / ALLOW`.

## Setup

```bash
python -m venv .venv
.venv/Scripts/activate          # Windows
pip install -r requirements.txt
python -m spacy download en_core_web_sm
cp ../.env.example ../.env
```

## Run

```bash
uvicorn detection.app.main:app --reload
# POST http://localhost:8000/detect
```

## Test

```bash
# from C:\Projects\SIH
pytest
```

## Eval

```bash
python detection/eval.py
```

Reports precision, recall, and FPR on a labeled set (10 positives + 5 negatives).
FPR > 20% exits with code 1.

## API

```
POST /detect
{
  "text": "...",
  "destination": "external",   // or "sanctioned"
  "user_role": "default"
}

→ {
  "decision": "BLOCK",         // ALLOW|WARN|REDACT|JUSTIFY|BLOCK
  "findings": [{
    "type": "SECRET_AWS_ACCESS_KEY",
    "span": [9, 29],
    "score": 1.0,
    "severity": "HIGH"
  }],
  "redaction_map": {}          // populated by gateway in Stage 1
}
```
