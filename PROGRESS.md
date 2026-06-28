# GenAI DLP — Build Progress

| Stage | Component | Status |
|-------|-----------|--------|
| 0 | Detection service `POST /detect` | passing |
| 1 | LLM Gateway (LiteLLM + guardrail) | passing |
| 2 | Browser extension (MV3) | passing |
| 3 | Ingestion / indexing + local scrubber | passing |
| 4 | Admin UI + roles + privacy | passing |
| Final | Wire-up, docker-compose, E2E smoke test | passing |

## Correctness/security hardening (post-audit)

Fixed: multi-message detection bypass (gateway scanned only the last message);
overlapping-span redaction corruption that broke unmask round-trip; crown-jewel
substring false positives (added `\b`); `destination` now escalates REDACT→BLOCK
on external (unsanctioned) destinations; role overrides can no longer weaken
REDACT below REDACT; audit retention now enforced on disk, not just in-memory;
keyword secrets caught from 8 chars; entropy threshold env-tunable; O(n) repo
ingestion via `add_many`. Regression tests added for the two high-severity gateway bugs.
