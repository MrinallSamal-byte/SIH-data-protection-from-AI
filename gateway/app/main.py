import logging
import os
import uuid
from pathlib import Path

import litellm
import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .audit import get_recent_events
from .guardrail import DetectionUnavailableError, _REFUSAL, pre_call, post_call

log = logging.getLogger(__name__)
app = FastAPI(title="GenAI DLP Gateway", version="1.0")

litellm.set_verbose = False  # suppress LiteLLM debug spam

INTERNAL_API_KEY = os.environ.get("INTERNAL_API_KEY", "")

# Presidio/spaCy analysis is CPU-heavy per message; cap so a huge prompt can't
# be used as a cheap DoS vector against /v1/chat/completions.
MAX_MESSAGE_LENGTH = 50_000

_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.yaml"


def _load_model_config() -> dict:
    """Load config.yaml's model_list into {model_name: litellm_params}.
    Missing/unreadable file disables the allowlist (logged), rather than
    hard-failing the whole gateway over a config typo."""
    try:
        with open(_CONFIG_PATH, encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
    except OSError:
        log.warning("config.yaml not found at %s — model allowlist disabled", _CONFIG_PATH)
        return {}
    return {entry["model_name"]: entry["litellm_params"] for entry in cfg.get("model_list", [])}


_MODEL_CONFIG = _load_model_config()


def _resolve_litellm_kwargs(model_name: str) -> dict:
    """Resolve a public model_name to real litellm call kwargs, substituting
    'env/VAR_NAME' references. Raises KeyError if not in the allowlist."""
    params = _MODEL_CONFIG[model_name]
    resolved = {}
    for key, value in params.items():
        if isinstance(value, str) and value.startswith("env/"):
            resolved[key] = os.environ.get(value[len("env/") :], "")
        else:
            resolved[key] = value
    return resolved


def _parse_gateway_api_keys() -> dict[str, str]:
    raw = os.environ.get("GATEWAY_API_KEYS", "")
    keys: dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair:
            continue
        key, _, role = pair.partition(":")
        keys[key] = role or "default"
    return keys


_GATEWAY_API_KEYS = _parse_gateway_api_keys()


def get_caller_role(authorization: str = Header(default="")) -> str:
    """Map 'Authorization: Bearer <key>' to a caller role via GATEWAY_API_KEYS.
    Open access (role="default") when GATEWAY_API_KEYS is unset — fine for
    local/dev, not recommended once reachable by more than your own machine."""
    if not _GATEWAY_API_KEYS:
        return "default"
    token = authorization[len("Bearer ") :].strip() if authorization.startswith("Bearer ") else ""
    role = _GATEWAY_API_KEYS.get(token)
    if role is None:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    return role


def require_internal_key(x_internal_key: str = Header(default="")) -> None:
    if INTERNAL_API_KEY and x_internal_key != INTERNAL_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-Internal-Key")


class Message(BaseModel):
    role: str
    content: str = Field(default="", max_length=MAX_MESSAGE_LENGTH)


class ChatRequest(BaseModel):
    model: str
    messages: list[Message]
    temperature: float = 0.7
    max_tokens: int | None = None


def _refusal_response(request_id: str, model: str) -> dict:
    return {
        "id": f"chatcmpl-{request_id}",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": _REFUSAL},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


@app.get("/internal/audit-events", dependencies=[Depends(require_internal_key)])
def internal_audit_events(n: int = 50) -> dict:
    return {"events": get_recent_events(n)}


@app.post("/v1/chat/completions")
async def chat_completions(req: ChatRequest, role: str = Depends(get_caller_role)):
    request_id = str(uuid.uuid4())
    messages = [m.model_dump() for m in req.messages]

    if _MODEL_CONFIG and req.model not in _MODEL_CONFIG:
        raise HTTPException(
            status_code=400,
            detail=f"Model '{req.model}' is not in the allowed model list (config.yaml)",
        )

    try:
        decision, messages = await pre_call(messages, req.model, request_id, role)
    except DetectionUnavailableError as exc:
        raise HTTPException(
            status_code=503, detail="DLP detection service is unavailable; request blocked (fail-closed)."
        ) from exc

    if decision == "BLOCK":
        return _refusal_response(request_id, req.model)

    # Forward to model via LiteLLM (unified API for OpenAI / Ollama / etc.)
    if _MODEL_CONFIG:
        kwargs = _resolve_litellm_kwargs(req.model)
    else:
        kwargs = {"model": req.model}
    kwargs.update(messages=messages, temperature=req.temperature)
    if req.max_tokens:
        kwargs["max_tokens"] = req.max_tokens

    try:
        response = await litellm.acompletion(**kwargs)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Upstream model error: {exc}") from exc

    reply = response.choices[0].message.content or ""
    reply = await post_call(reply, request_id, req.model)
    response.choices[0].message.content = reply

    return response
