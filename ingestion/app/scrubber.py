"""
Local scrubber: optional Ollama paraphrase path.
Only calls local models — no external network calls.
Marks rewritten content with a sentinel so downstream knows it was paraphrased.
"""
from __future__ import annotations

import logging
import os

import httpx

log = logging.getLogger(__name__)

_OLLAMA_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
_MODEL = os.environ.get("SCRUBBER_MODEL", "llama3.2")
_PARAPHRASE_PROMPT = (
    "Rewrite the following code snippet to preserve its logic and structure "
    "but use different variable and function names. Output only the rewritten code, "
    "no explanation.\n\n{code}"
)


def paraphrase(text: str) -> tuple[str, bool]:
    """
    Attempt a local Ollama paraphrase. Returns (result_text, was_paraphrased).
    If Ollama is unreachable or returns an error, returns (original, False).
    """
    try:
        resp = httpx.post(
            f"{_OLLAMA_URL}/api/generate",
            json={"model": _MODEL, "prompt": _PARAPHRASE_PROMPT.format(code=text), "stream": False},
            timeout=30.0,
        )
        resp.raise_for_status()
        data = resp.json()
        result = data.get("response", "").strip()
        if result:
            return f"# [DLP-PARAPHRASED]\n{result}", True
    except Exception as exc:
        log.warning("Scrubber/Ollama unavailable: %s", type(exc).__name__)
    return text, False
