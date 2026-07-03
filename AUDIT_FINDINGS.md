# GenAI DLP — Audit Findings & Production-Readiness Review

Reviewed: every `.py`/`.js`/`.json`/`.yml`/`.md` file in the repo (detection, gateway, ingestion, admin, extension, e2e, tests, configs), read directly, file by file — no code was executed and the extension was not loaded in a real browser. This replaces the Jun-30 version of this document.

## Read this first: the README and the code have diverged

Today (Jul 2), uncommitted edits were made to `README.md` and `.env.example` that describe a whole round of fixes: real HTTP `/internal/*` endpoints replacing direct Python imports, `INTERNAL_API_KEY`/`ADMIN_USERNAME`/`GATEWAY_API_KEYS` auth, fail-closed/fail-open wrapping in the gateway, Aadhaar/PAN/GSTIN recognizers, more secret patterns, a GitHub Actions CI pipeline.

**None of it was implemented.** Every one of those claims was checked directly against the current source and is false:

- `detection/app/main.py` has exactly one route (`POST /detect`). There is no `/internal/*` anything.
- `grep`-ing every `.py` file for `INTERNAL_API_KEY`, `GATEWAY_API_KEYS`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `X-Internal-Key`, `HTTPBasic` returns **zero matches, repo-wide**. These env vars exist only in `.env.example` prose; no code reads them.
- `admin/app/main.py` still opens with the exact same direct imports the Jun-30 audit quoted as critical bug #1 (`from detection.app.crown import ...`, `from gateway.app.audit import get_recent_events`, `from ingestion.app.indexer import index_status`), docstring included ("Imports directly from detection/gateway modules (same process in dev)").
- `ingestion/app/indexer.py` still does `from detection.app.similarity import add_to_corpus, add_many, clear_corpus` — the exact import the old audit flagged.
- `gateway/app/guardrail.py`'s `pre_call`/`post_call` still have **no try/except** around their detection HTTP calls.
- `gateway/app/main.py`'s `ChatRequest` has no user/role/auth field at all; `config.yaml` is still never loaded by any code.
- `detection/app/pii.py` has no Aadhaar/PAN/GSTIN recognizer; `detection/app/secrets.py` still only covers AWS/GitHub/JWT/PEM/generic-keyword.
- `.github/workflows/` does not exist anywhere in the repo, despite README claiming tests "now also run automatically on every push via GitHub Actions."
- The **per-service** READMEs (`detection/README.md`, `gateway/README.md`, `extension/README.md`) were never touched and still accurately describe the old, unfixed behavior — which is how this is easy to confirm: they contradict the top-level README directly. `extension/README.md` in particular contains no mention whatsoever of the "fixed timing bug" the top-level README says to go read there.

Practically: **treat this repo as if the Jun-30 audit's findings are still 100% open**, plus the new items below. The rest of this document describes the actual current state of the code, not the aspirational one in the README.

---

## What's already genuinely solid

Worth saying up front, unchanged from before: the policy engine's BLOCK-floor design (`detection/app/policy.py`) correctly stops role overrides from weakening BLOCK or REDACT, the overlapping-span handling in `gateway/app/tokenizer.py` (greedy outermost-span selection) is correct and round-trips, the multi-message scan in `guardrail.py`'s `pre_call` genuinely checks every message (not just the last), the abstract-tokenization MinHash approach in `similarity.py` is a reasonable design, and the audit log is genuinely content-redacted (verified by reading the actual committed `gateway/audit.jsonl` — every entry is `finding_types` only, never raw values). These are real strengths; the gaps below are about what's missing or still broken, not about this code being sloppy.

---

## 🔴 Critical — these silently don't work once you actually run `docker compose up`

### 1. Admin UI changes, role overrides, and ingested code still never reach the real services (unchanged from Jun 30)
`admin/app/main.py` imports `detection.app.crown`, `detection.app.policy`, `gateway.app.audit`, and `ingestion.app.indexer` directly. `ingestion/app/indexer.py` imports `detection.app.similarity` directly. These only share state if everything runs in **one Python process**. `docker-compose.yml` runs `detection`, `gateway`, `ingestion`, and `admin` as **four separate containers**, each with its own process memory — the same Docker image, but four independent OS processes, so each has its own copy of every module-level dict (`_crown_terms`, `_ROLE_OVERRIDES`, `_events`, `_corpus`). So in the deployed system:
- Adding/removing a crown jewel in the Admin UI updates *admin's own copy* — the real `detection` container serving `/detect` never sees it.
- Role overrides set in the Admin UI never affect real policy decisions.
- The "Live Event Feed" reads admin's own empty copy of `gateway.app.audit._events` — expect "No events yet" forever in the real deployment, no matter how much traffic the real gateway container handles.
- `POST /ingest` updates ingestion's own local LSH corpus; detection's corpus (the one actually checked on `/detect`) stays empty. **Proprietary-code detection of anything you ingest does not work in the docker-compose deployment.**

Confirmed via `admin/tests/test_admin.py` and `e2e/smoke_test.py`, both of which only pass because they exercise these modules in one shared pytest process — `e2e/smoke_test.py`'s own docstring says "All services share the same Python runtime," which is exactly why this has never failed a test.

**Fix:** add real HTTP endpoints on detection/gateway (e.g. `POST /internal/crown-jewels`, `/internal/role-overrides`, `/internal/corpus`, `GET /internal/audit-events`), gate them behind a shared secret header, and have admin/ingestion call those instead of importing. (The `.env.example`/README already describe roughly this design — it just needs to actually be written.)

### 2. No auth anywhere, on any service
Zero code reads `INTERNAL_API_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, or `GATEWAY_API_KEYS`. Every route is open:
```
curl -X POST localhost:8003/api/roles -d "role=anyone&from_decision=REDACT&to_decision=ALLOW"
```
silently neutralizes PII/secret redaction for a whole role, from anyone with network access. `/v1/chat/completions`, `/detect`, `/ingest`, and the admin write endpoints all have no authentication whatsoever. This is the first thing to close before this touches real traffic — and once issue #1 is fixed, these are the exact endpoints that need the auth, so it's efficient to build both together.

### 3. `gateway/app/guardrail.py`'s `pre_call` and `post_call` have no error handling at all
```python
resp = await client.post(f"{DETECTION_URL}/detect", json={"text": content, "destination": "sanctioned"})
results.append(resp.json())
```
No try/except anywhere in either function, and `main.py` doesn't wrap the call to `pre_call`/`post_call` either. If the detection container is down, restarting, or slow past the 10s timeout:
- Every request to `/v1/chat/completions` throws an unhandled exception → FastAPI 500, not a deliberate response.
- On the **post_call** path this happens *after* the upstream model call already succeeded (and, if it's a paid API, already been billed) — a transient detection hiccup throws away a completed, possibly-paid LLM response.

No test exercises this path either — `gateway/tests/test_guardrail.py` mocks `httpx.AsyncClient` in every test, so a detection-service outage has literally never been simulated. Wrap both calls in try/except and pick an explicit policy (fail-closed on `pre_call` given the README's own stated intent, fail-open with a logged warning on `post_call`).

---

## 🟠 High severity

### 4. Repo hygiene: committed audit log and pycache since the very first commit
`git ls-files | grep audit` shows `gateway/audit.jsonl` has been tracked since the initial commit (`8c64dd4 base layer is done` — currently the *only* commit in the repo). `git log --stat` on that commit also shows dozens of `__pycache__/*.pyc` files committed alongside the source. `.gitignore` was added today (still uncommitted) and lists both `gateway/audit.jsonl` and `__pycache__/`, but **adding a path to `.gitignore` does not untrack a file that's already committed** — `gateway/audit.jsonl` will keep showing as a tracked, diffable file on every future commit unless explicitly removed from the index. Its current content is genuinely content-redacted (spot-checked — only `finding_types`, no raw values), so this isn't a live secrets leak, but it's exactly the kind of runtime artifact that shouldn't be in version control, and the `.pyc` files are pure repo bloat.
**Fix:** `git rm -r --cached gateway/audit.jsonl **/__pycache__` (keep the working-tree files, just untrack them) in the same commit that adds `.gitignore`.

### 5. `ingestion/app/scrubber.py` (local Ollama paraphrase) is dead code
`grep`-ing the whole repo for `paraphrase`/`scrubber` usage outside of `scrubber.py` itself returns nothing — `ingest_repo()` and `ingest_file()` in `indexer.py` never call `paraphrase()`. `SCRUBBER_MODEL` in `.env.example` configures a feature that cannot currently run. Either wire it into the ingestion pipeline (with a per-file opt-in, since paraphrasing every chunk through a local LLM will be slow on a large repo) or remove the dead code and the misleading env var.

### 6. Docker Compose: `OLLAMA_BASE_URL` is never repointed at the bundled `ollama` service
`docker-compose.yml` defines an `ollama` service, but neither the `gateway` nor `ingestion` blocks override `OLLAMA_BASE_URL`. `.env.example`'s default (`http://localhost:11434`) is passed through verbatim via `env_file: .env` — and inside a container, `localhost` means "this container," not the sibling `ollama` container or the host machine. Result: with a fresh `.env` and `docker compose up`, any Ollama-backed model request from the gateway, or any scrubber call from ingestion (once #5 is fixed), will fail to connect. Needs `OLLAMA_BASE_URL: "http://ollama:11434"` added to both blocks, or clear documentation that using local Ollama under Compose requires a manual override.

---

## 🟡 Medium — feature gaps and doc/reality mismatches

- **`gateway/config.yaml` is dead**, exactly as before. `gateway/README.md` still says "Supported models: See config.yaml. Default: any LiteLLM-supported model string" — an honest description of the current (unvalidated) behavior, which directly contradicts the top-level README's new claim that models are "validated against config.yaml's allowlist."
- **The role-override system is still unreachable from real gateway traffic.** `ChatRequest` has no role/auth field; `pre_call`'s signature is `(messages, model, request_id)` — no role parameter exists to thread through. The admin-configurable per-role policy override is a real, tested feature (`test_role_override_applied_in_policy` passes) that the live `/v1/chat/completions` path can never exercise.
- **PII recognizers are still US/EU-centric only** — `CREDIT_CARD`, `US_SSN`, `US_BANK_NUMBER`, `IBAN_CODE`, `PERSON`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, plus the custom `EMP_ID`. No Aadhaar, PAN, GSTIN, voter ID, or Indian passport recognizer exists anywhere in `pii.py`, despite this being an SIH (India-focused) project and the top-level README now claiming these exist. Adding a few custom Presidio `PatternRecognizer`s here (Aadhaar even has a Verhoeff checksum, like Presidio's own SSN/credit-card validation) would be a genuinely distinctive, low-effort feature.
- **Secret patterns are still just AWS + GitHub + JWT + PEM + generic keyword/entropy.** No Slack (`xox[baprs]-`), Stripe (`sk_live_`/`pk_live_`), Google API key (`AIza...`), Azure, Twilio, SendGrid, or npm token pattern exists in `secrets.py`, despite the top-level README's claim.
- **Eval set is still 15 hand-picked samples** (10 positive, 5 negative) — `eval.py`'s own docstring says so. Fine for a development sanity check, too small to trust the precision/recall/FPR numbers if quoted to judges or stakeholders.
- **`JUSTIFY` still doesn't collect a justification.** No UI or API surface exists for a user to provide a reason; the request just proceeds with a warning logged — functionally indistinguishable from `WARN`.
- **No max-length validation on `DetectRequest.text` or `ChatRequest`.** Still nothing stopping an oversized payload from being slow (Presidio/spaCy) or memory-heavy — a straightforward DoS vector against `/detect` and `/v1/chat/completions`.

---

## 🟡 Browser extension — the claimed fix is not in the code

- **The async-before-`preventDefault()` timing bug is still present**, verified by reading `content.js` lines 87–98:
  ```js
  async function handleBeforeSubmit(event) {
    const text = getPromptText();
    if (!text) return;
    const result = await checkText(text);      // <-- awaits the network call FIRST
    if (result.decision === "BLOCK" || result.decision === "REDACT") {
      event.preventDefault();                  // <-- called too late to reliably stop anything
  ```
  The event finishes dispatching (and the browser/React may act on it) before this `await` resolves; calling `preventDefault()` afterward is not guaranteed to stop the default action. This is exactly the bug the top-level README claims was fixed — but `extension/README.md`, the file the top-level README points to for the writeup, contains **no mention of this bug or any fix** at all. Whatever fix was intended was never written.
- **Click-to-send still bypasses detection entirely.** `content.js` only listens for `keydown` (Enter without Shift, line 103) and the native `submit` event (line 114) — there is still no click listener on the actual Send button. React SPAs (ChatGPT/Gemini/Claude.ai/Copilot) typically wire their Send button to an `onClick` handler that calls `fetch`/XHR directly, without ever dispatching a native `submit` event — meaning mouse-clicking Send likely sends the prompt with **zero detection**, unverified live but unchanged from the prior audit's assessment. `extension/tests/test_extension_structure.py` only checks JS source text, so this can't be caught by the current test suite.
- **`"world": "MAIN"` is still used** (`manifest.json` line 32) — `content.js`'s `fetch()` calls run in the host page's own JS context, subject to that page's CSP. No mitigation (e.g. routing the network call through `background.js` via `chrome.runtime.sendMessage`) has been added.
- **`DETECTION_URL` is still a hardcoded literal** (`content.js` line 13: `"http://localhost:8000/detect"`) — not read from `chrome.storage` at all, unlike `sanctionedUrl` which background.js does put in `chrome.storage.sync`. Not configurable for an enterprise rollout across employee machines.
- **`getPromptText()` still hardcodes brittle per-site CSS selectors** (`textarea#prompt-textarea`, `.ProseMirror`, etc.) — unchanged.
- **Still no visible indicator when detection is unreachable.** `checkText()`'s catch block fails open silently (`return { decision: "ALLOW", findings: [] }`); `popup.js` only shows the extension's on/off toggle state, not whether the detection service actually responds.
- **Blocklist (`rules.json`) is still exactly 4 domains** (perplexity.ai, poe.com, character.ai, you.com) — unchanged.

---

## 🟢 Testing & CI gaps

- **No CI pipeline exists.** No `.github/` directory anywhere in the repo — confirmed by direct filesystem check — despite the top-level README explicitly claiming "Both now also run automatically on every push via GitHub Actions (`.github/workflows/ci.yml`)." This is a checkable, false claim about automated testing.
- **`e2e/smoke_test.py` still runs every service in one process** via `httpx.ASGITransport`, by its own docstring ("All services share the same Python runtime... routes gateway → detection without real HTTP servers"). It's a good test of application logic but structurally cannot catch the cross-container bug in finding #1 — which is exactly why that bug has never once failed a test.
- **Extension tests remain structural only** — `test_extension_structure.py` checks manifest JSON validity and greps for substrings in the JS source (e.g. `"catch" in content`), not real DOM/browser behavior. Both extension issues above are invisible to it.

---

## ⚪ Small bugs / inconsistencies

- `admin/app/main.py`'s docstring still says "Runs on port 8002 (ADMIN_PORT env var)" — there is no `ADMIN_PORT` anywhere, docker-compose assigns admin port **8003**, and 8002 is ingestion's port. Unchanged from Jun 30.
- Root `requirements.txt` is the only one the Dockerfile installs (`COPY requirements.txt .`); `detection/requirements.txt` and `gateway/requirements.txt` are still dead. `python-dotenv` is still pinned differently between root (`1.0.1`) and detection's own file (`1.2.2`) — harmless today, still worth reconciling.
- `secrets.py`'s high-entropy fallback still only checks whether a candidate span's *start* falls inside an already-flagged span (`if any(s <= m.start() < e for s, e in flagged)`), not full overlap — a long high-entropy run starting a few characters before an AWS/GitHub match can still double-count as a second `SECRET_HIGH_ENTROPY` finding.
- `.env.example`'s `TOKEN_HMAC_KEY` now ships a literal non-empty default (`dev-key-change-in-production`) instead of being blank. This is arguably worse than before: a blank default forces the operator to set something before the app even starts meaningfully; a plausible-looking default invites someone to leave it as-is in a real deployment, silently making every redaction token guessable/reversible by anyone who reads this public repo.
- `ingestion/app/walker.py` has a `_MAX_BYTES = 500_000` cap (good — no unbounded-memory risk, contrary to what a first read might suggest), but no equivalent cap exists in `detection/app/models.py`'s `DetectRequest.text` (see medium-severity item above) — worth applying the same discipline there.

---

## Suggested order of attack

1. **Actually build the cross-process fix (#1)** — this is the single highest-blast-radius gap, and the README/`.env.example` already sketch the intended shape (`/internal/*` endpoints + shared secret header); it just needs to be written.
2. **Add auth to those same new endpoints, plus the admin UI and the gateway** while you're in that code — a single shared-secret dependency covers most of it.
3. **Wrap `pre_call`/`post_call`'s detection calls in try/except** with an explicit fail-closed/fail-open decision per path, and add a test that actually simulates detection being down.
4. **Commit `.gitignore` and untrack `gateway/audit.jsonl` + `__pycache__`** (`git rm -r --cached ...`) in the same change.
5. **Thread a role/identity through the gateway** (even a simple API-key → role header) so the already-built role-override system becomes reachable from real traffic.
6. **Fix or remove**: `gateway/config.yaml` (either enforce it or stop claiming it's enforced), `ingestion/app/scrubber.py` (wire it in or delete it), the `OLLAMA_BASE_URL` docker-compose wiring gap.
7. **Add Aadhaar/PAN/GSTIN recognizers** and expand secret patterns (Slack/Stripe/Google/Twilio/SendGrid/npm) — both are genuinely additive, low-risk, and likely to matter for an SIH submission specifically.
8. **Fix the extension's timing bug for real** (synchronous `preventDefault()` before the async check, not after) and add a click listener on the Send button, then manually test against all four live sites.
9. **Stand up actual CI** (`.github/workflows/ci.yml` running `pytest` and `eval.py`'s FPR gate) — currently a false claim in the README, cheap to make true.
10. **Reconcile the README with reality** — either implement the claims or roll the docs back to describe what's actually there. Right now a reviewer who reads the README and then reads the code will find they don't match on nearly every major point, which is worse for credibility than the gaps themselves.

---

## What wasn't verified

This was a static read-through via direct file access only — nothing was executed. Specifically not verified: actually running `docker compose up` and reproducing the cross-container symptoms live; loading the extension in a real Chrome/Edge profile against the four target sites (in particular, whether mouse-clicking Send truly bypasses detection, and whether the async `preventDefault()` truly fails to block — both are strongly implied by the code but not confirmed in a live browser); current CSP headers served by ChatGPT/Gemini/Claude.ai/Copilot; whether a real `.env` file has ever existed on this machine outside git.
