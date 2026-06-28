# GenAI DLP System

Self-hosted, open-source Data Loss Prevention for GenAI workflows.
Everything runs locally — no external network calls in the detection path.

## Architecture

```
Browser
  |
  | (Manifest V3 extension intercepts prompts)
  v
LLM Gateway  :8001  ─── POST /v1/chat/completions (OpenAI-compatible)
  |
  | pre_call: detect -> tokenize if REDACT
  v
Detection Service  :8000  ─── POST /detect
  |
  +── Crown Jewels (stdlib re)
  +── Secrets (regex + Shannon entropy)
  +── PII (Microsoft Presidio + spaCy)
  +── Proprietary Code (MinHash LSH + abstract tokenization)
  |
  v
Policy Engine  ─── BLOCK | REDACT | JUSTIFY | WARN | ALLOW
  |
  +── BLOCK:   refusal returned, no upstream call
  +── REDACT:  HMAC-stable tokens replace values; unmasked post-response
  +── JUSTIFY: request reaches model with warning logged
  |
  v
LiteLLM  ─── OpenAI / Ollama / other providers
  |
  | post_call: unmask, scan response for leaks, audit
  v
Audit Log (content-redacted: types only, never raw values)

Ingestion Service  :8002  ─── indexes repos into MinHash LSH corpus
Admin UI           :8003  ─── HTMX dashboard, crown jewels editor, role overrides
```

## Quick Start

```bash
cp .env.example .env
# Edit .env: set CROWN_JEWELS, OPENAI_API_KEY or OLLAMA_BASE_URL
docker compose up --build
```

Services:
- Detection: http://localhost:8000
- Gateway: http://localhost:8001
- Ingestion: http://localhost:8002
- Admin UI: http://localhost:8003

## Ingest a Repo

```bash
curl -X POST http://localhost:8002/ingest -H 'Content-Type: application/json' \
     -d '{"root": "/path/to/your/repo"}'
```

## Browser Extension

Load `extension/` as an unpacked Chrome/Edge extension. It intercepts prompts
on ChatGPT, Gemini, Claude.ai, and Copilot before they are submitted.

## Run Tests

```bash
python -m pytest
```

## Threat Model

### What this protects against
- Developers accidentally pasting secrets (API keys, tokens, certificates) into AI chat
- Employees sending PII (email, SSN, credit card) to unsanctioned AI endpoints
- Copying proprietary code (algorithms, internal APIs) into public AI services
- Unapproved use of unsanctioned AI domains

### What this does NOT protect against
- Retyped or paraphrased content (no semantic similarity)
- Screenshots or image uploads
- Mobile devices (extension is browser-only)
- BYOD devices (no MDM enforcement)
- Other browsers (Firefox, Safari not supported)
- Certificate-pinned native apps
- Insider threats who disable the extension
- Content that doesn't match patterns (novel data types not configured)
- Low-entropy or short standalone secrets (e.g. passphrases) that match no named
  pattern and don't follow a secret keyword like `password=` / `token=`
- Occasional secret false positives on benign high-entropy strings (asset-hash
  URLs, long base64 blobs); tune `SECRET_ENTROPY_THRESHOLD`
- Model-generated leaks in responses: `post_call` scans and **logs** them for
  audit but does not block or alter the response (advisory only)

### Non-Goals
- This system is NOT a substitute for proper data classification and access controls
- It is NOT a CASB (Cloud Access Security Broker) — it has no network-level visibility
- It does NOT enforce compliance on its own — it is an early warning and friction system
- The browser extension can be disabled by any user with Chrome developer mode

## Configuration

See `.env.example` for all environment variables.

Key settings:
- `CROWN_JEWELS` — comma-separated list of protected terms
- `OPENAI_API_KEY` — for OpenAI models via gateway
- `OLLAMA_BASE_URL` — for local models (default: http://localhost:11434)
- `TOKEN_MAP_TTL` — seconds before redaction tokens expire (default: 300)
- `TOKEN_HMAC_KEY` — secret for deriving stable redaction tokens (set in production)
- `LOG_RETENTION_HOURS` — audit retention window, enforced in-memory **and** on disk (default: 72)
- `SECRET_ENTROPY_THRESHOLD` — entropy cutoff for unstructured secret detection (default: 4.5)

**Destination semantics:** the detection API takes a `destination`. On
`sanctioned` (the gateway) a PII/secret hit is `REDACT`ed in-line; on `external`
(the browser extension on public AI sites) it escalates to `BLOCK`, because a
paste into a third-party site cannot be redacted — only prevented.

## License

All dependencies are permissively licensed (MIT, Apache 2.0, or BSD).
See individual package licenses in the virtual environment.
