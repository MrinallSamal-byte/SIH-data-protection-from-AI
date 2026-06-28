# LLM Gateway

OpenAI-compatible DLP gateway. Intercepts prompts, redacts sensitive data, forwards to model, unmasks responses.

## Flow

```
User → POST /v1/chat/completions
       ↓
       pre_call: POST detection_svc/detect
         BLOCK  → refusal, no upstream call
         REDACT → HMAC-tokenize sensitive spans → forward redacted
         other  → forward as-is
       ↓
       litellm.acompletion(model, redacted_messages)
       ↓
       post_call: unmask tokens, scan output for leaks
       ↓
User ← unmasked response
```

## Run

```bash
# Start detection service first:
uvicorn detection.app.main:app --port 8000

# Then gateway:
OPENAI_API_KEY=sk-... uvicorn gateway.app.main:app --port 8001
```

## Supported models

See `config.yaml`. Default: any LiteLLM-supported model string.

## Tokenization

Tokens are HMAC-stable: same input → same token (across multiple occurrences in a prompt, the model sees consistent placeholders). Format-preserving where possible (email → valid email, name → valid name) so the model reasons coherently.

Token maps expire after `TOKEN_MAP_TTL` seconds (default 300s).
