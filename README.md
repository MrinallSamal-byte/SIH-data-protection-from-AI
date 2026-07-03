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
  |  optional: Authorization: Bearer <key> -> caller role (GATEWAY_API_KEYS)
  |  model validated against config.yaml's allowlist
  |
  | pre_call: detect -> tokenize if REDACT (fails CLOSED if detection is down)
  v
Detection Service  :8000  ─── POST /detect
  |
  +── Crown Jewels (stdlib re)
  +── Secrets (regex + Shannon entropy: AWS/GitHub/Slack/Stripe/Google/Twilio/SendGrid/npm)
  +── PII (Microsoft Presidio + spaCy: email/SSN/card/phone + Aadhaar/PAN/GSTIN)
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
  | post_call: unmask, scan response for leaks, audit (advisory-only, fails OPEN)
  v
Audit Log (content-redacted: types only, never raw values)

Ingestion Service  :8002  ─── indexes repos, pushes chunks to detection's corpus over HTTP
Admin UI           :8003  ─── HTMX dashboard; calls detection/gateway's /internal/* endpoints
                               over HTTP (not a Python import) so writes reach the real
                               running services — see "Shared state across services" below.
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

**Everything above works with zero additional config** (all auth is opt-in — see
"Auth" below). Before running this anywhere reachable by more than your own
machine, also set `INTERNAL_API_KEY`, `ADMIN_USERNAME`/`ADMIN_PASSWORD`, and
`GATEWAY_API_KEYS` in `.env`.

## Vercel Deployment

`api/index.py` re-exports the ASGI app from `vercel_app/main.py` — Vercel's
Python runtime auto-detects any `app` object under `api/` as a serverless
function; `vercel.json` rewrites every path to it. That wrapper combines the
existing detection, gateway, ingestion, and admin routes into one ASGI app for
Vercel, while the Docker Compose setup still runs them as four separate
services. `pyproject.toml` has a real PEP 621 `[project]` table (name,
`requires-python`, `dependencies`) so Vercel's `uv lock` step can resolve
dependencies.

**This dependency list is deliberately smaller than `requirements.txt`** —
Vercel's Python functions have a hard 500MB bundle cap. `datasketch` is
excluded (it pulls in `scipy`, ~100MB+, almost entirely for one
`MinHashLSHEnsemble` call); `detection/app/similarity.py` degrades to a no-op
when it's missing instead of crashing, so **proprietary-code similarity
detection is disabled on the Vercel deployment** — crown jewels, secrets, and
PII/Aadhaar/PAN/GSTIN detection are unaffected. `presidio-anonymizer` is
removed everywhere (also dropped from `requirements.txt`) since nothing
actually imports it. If you add a new dependency, check its installed size
before adding it to `pyproject.toml`'s list — Docker has no such limit, so
`requirements.txt` can stay more complete.

Set these Vercel environment variables before exposing a production deployment:
- `INTERNAL_API_KEY`: shared service-to-service key for `/internal/*` routes
- `ADMIN_USERNAME` and `ADMIN_PASSWORD`: protects the admin dashboard
- `TOKEN_HMAC_KEY`: strong secret for stable redaction tokens
- `GATEWAY_API_KEYS`: caller API keys and roles for `/v1/chat/completions`
- `OPENAI_API_KEY` or another LiteLLM provider configuration used by `gateway/config.yaml`
- `SELF_BASE_URL`: optional fallback like `https://your-app.vercel.app` if Vercel system env vars are disabled
- `SPACY_MODEL`: defaults to `blank` automatically when `VERCEL` is set (no
  Docker-style `spacy download` build step exists here, and downloading a
  model at cold start isn't reliable) — override explicitly if you package a
  real spaCy model into the deployment yourself

**Serverless statelessness:** unlike docker-compose's long-lived containers, a
Vercel function instance can be recycled between requests. Crown jewels, role
overrides, the audit-event buffer, and the ingested proprietary-code corpus
all still live in each instance's process memory (see "Shared state across
services" below) — on Vercel that means they can reset on a cold start, not
just "per container." Fine for a demo; for a real deployment, the state needs
to move behind the `/internal/*` endpoints into something durable (Redis, a
database) — the endpoints themselves wouldn't need to change.

## Shared state across services

Admin's crown-jewel editor, role overrides, live event feed, and ingestion's
corpus pushes all go over real HTTP to detection's/gateway's `/internal/*`
endpoints now, instead of importing their Python modules directly. The
previous direct-import approach only shared state when everything ran in one
Python process (true for tests, **not** true for `docker-compose.yml`'s four
separate containers) — see `AUDIT_FINDINGS.md` #1 for the full writeup.

**Current limitation:** this makes the *current* topology (one instance per
service) correct, but state (crown jewels, role overrides, the proprietary-
code corpus, the audit log) still lives in each service's own process memory.
Running more than one replica of detection, for example, would need a shared
store (Redis, a database) behind these same endpoints — the endpoints
themselves wouldn't need to change, just what's behind them.

## Auth (all opt-in, off by default)

| What | Env var | Protects |
|------|---------|----------|
| Internal endpoints | `INTERNAL_API_KEY` | `/internal/*` on detection & gateway (crown jewels, role overrides, corpus, audit events) |
| Admin dashboard | `ADMIN_USERNAME` + `ADMIN_PASSWORD` | The whole admin UI (HTTP Basic) |
| Gateway callers | `GATEWAY_API_KEYS` (`key:role,key2:role2`) | `/v1/chat/completions` — also the only way the admin UI's per-role policy overrides become reachable from real traffic |

Each is independently off until configured, so a fresh clone/demo works
immediately; set all three with the same `INTERNAL_API_KEY` across every
service before this is reachable by anyone else.

## Ingest a Repo

```bash
curl -X POST http://localhost:8002/ingest -H 'Content-Type: application/json' \
     -d '{"root": "/path/to/your/repo"}'
```

## Browser Extension

Load `extension/` as an unpacked Chrome/Edge extension. It intercepts prompts
on ChatGPT, Gemini, Claude.ai, and Copilot before they are submitted — see
`extension/README.md` for a fixed timing bug worth understanding before
touching `content.js` (short version: an `async` handler that awaits a
network check *before* calling `preventDefault()` doesn't actually block
anything, because the event finishes dispatching before the check resolves).

## Run Tests

```bash
python -m pytest
python detection/eval.py   # precision/recall/FPR on a labeled set; fails if FPR > 20%
```

Both now also run automatically on every push via GitHub Actions (`.github/workflows/ci.yml`).

## Threat Model

### What this protects against
- Developers accidentally pasting secrets (API keys, tokens, certificates) into AI chat
- Employees sending PII — email, SSN, credit card, or India-specific identifiers
  (Aadhaar, PAN, GSTIN) — to unsanctioned AI endpoints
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
- Browser-extension submissions that outrun its ~350ms debounced background
  check (e.g. pasting and immediately hitting Enter) — that one submission
  fails open; see `extension/README.md` "Known limitations"
- Running more than one replica of any single service (see "Shared state
  across services" above)
- GSTIN's own checksum digit is not validated (regex/structure only) — see
  `detection/README.md`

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
- `SPACY_MODEL` — spaCy model for PII's NER recognizers (default: `en_core_web_sm`; set to
  `blank` to run pattern-only, e.g. offline/CI — see `detection/README.md`)
- `INTERNAL_API_KEY`, `ADMIN_USERNAME`/`ADMIN_PASSWORD`, `GATEWAY_API_KEYS` — see "Auth" above

**Destination semantics:** the detection API takes a `destination`. On
`sanctioned` (the gateway) a PII/secret hit is `REDACT`ed in-line; on `external`
(the browser extension on public AI sites) it escalates to `BLOCK`, because a
paste into a third-party site cannot be redacted — only prevented.

## License

All dependencies are permissively licensed (MIT, Apache 2.0, or BSD).
See individual package licenses in the virtual environment.
