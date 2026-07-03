"""
DLP guardrail hooks for the LLM gateway.

pre_call  — detect sensitive data; BLOCK or REDACT before forwarding to model.
post_call — unmask tokens in response; scan output for leaks; audit.
"""
import logging
import os

import httpx

from .audit import log_event
from .tokenizer import redact, unmask

log = logging.getLogger(__name__)

DETECTION_URL = os.environ.get("DETECTION_URL", "http://localhost:8000")
_REFUSAL = (
    "I'm unable to process this request: it contains sensitive data "
    "(secrets, PII, or proprietary content) that cannot be shared with AI systems. "
    "Please remove the sensitive information and try again."
)


class DetectionUnavailableError(Exception):
    """Raised by pre_call when the detection service can't be reached — the
    gateway is the primary control, so this fails CLOSED (caller returns 503
    rather than silently forwarding unscanned content)."""


# strictness order — the overall decision is the strictest across all messages
_RANK = {"ALLOW": 0, "WARN": 1, "JUSTIFY": 2, "REDACT": 3, "BLOCK": 4}


async def pre_call(
    messages: list[dict], model: str, request_id: str, role: str = "default"
) -> tuple[str, list[dict]]:
    """
    Detect over EVERY message — not just the last user message — so sensitive
    data in earlier turns, system messages, or assistant content cannot bypass
    detection while still being forwarded upstream. Returns (decision, messages).
    On REDACT, each offending message is redacted under one shared request_id map.

    Fails CLOSED: if the detection service can't be reached, raises
    DetectionUnavailableError rather than forwarding unscanned content.
    """
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            results: list[dict] = []
            for m in messages:
                content = m.get("content", "")
                if not content:
                    results.append({"decision": "ALLOW", "findings": []})
                    continue
                resp = await client.post(
                    f"{DETECTION_URL}/detect",
                    json={"text": content, "destination": "sanctioned", "user_role": role},
                )
                resp.raise_for_status()
                results.append(resp.json())
    except (httpx.HTTPError, ValueError) as exc:
        log.error("Detection service unreachable during pre_call: %s", exc)
        raise DetectionUnavailableError(str(exc)) from exc

    decision = max((r["decision"] for r in results), key=lambda d: _RANK.get(d, 0), default="ALLOW")
    finding_types = [f["type"] for r in results for f in r["findings"]]

    log_event(
        request_id=request_id,
        stage="pre_call",
        decision=decision,
        finding_types=finding_types,
        model=model,
    )

    if decision == "REDACT":
        messages = [
            {**m, "content": redact(m["content"], r["findings"], request_id)}
            if r["decision"] == "REDACT" and r["findings"] and m.get("content")
            else m
            for m, r in zip(messages, results)
        ]

    return decision, messages


async def post_call(
    response_text: str, request_id: str, model: str
) -> str:
    """
    Unmask tokens, scan response for leaks, return unmasked text.

    Advisory only, fails OPEN: this scan LOGS model-generated leaks for audit
    but does not block/alter the response, and a detection outage here must
    not throw away an already-completed (possibly paid) LLM response.
    """
    unmasked = unmask(response_text, request_id)

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                f"{DETECTION_URL}/detect",
                # scan the TOKENIZED response (pre-unmask); destination=sanctioned
                # so a REDACT-tier leak is logged as REDACT, not escalated to BLOCK
                json={"text": response_text, "destination": "sanctioned"},
            )
            resp.raise_for_status()
        result = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("Detection service unreachable during post_call leak-scan: %s", exc)
        return unmasked

    if result["findings"]:
        log_event(
            request_id=request_id,
            stage="post_call_leak",
            decision=result["decision"],
            finding_types=[f["type"] for f in result["findings"]],
            model=model,
        )

    return unmasked
