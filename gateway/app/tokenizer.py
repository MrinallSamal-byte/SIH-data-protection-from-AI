"""
Reversible tokenization: stable HMAC-based tokens (same input → same token),
format-preserving where possible, stored locally under a short TTL.
"""
import hashlib
import hmac as _hmac
import os
import time
from dataclasses import dataclass, field

_HMAC_KEY = os.environ.get("TOKEN_HMAC_KEY", "dev-key-change-in-production").encode()
_TTL = int(os.environ.get("TOKEN_MAP_TTL", "300"))  # seconds


def _hmac8(value: str) -> str:
    return _hmac.new(_HMAC_KEY, value.encode(), hashlib.sha256).hexdigest()[:8]


def _make_token(entity_type: str, original: str) -> str:
    """Format-preserving stable token. Same input → same token (HMAC deterministic)."""
    h = _hmac8(original)
    if "EMAIL" in entity_type:
        return f"user_{h}@dlp.invalid"
    if "PERSON" in entity_type:
        return f"Person_{h}"
    if "CREDIT_CARD" in entity_type:
        # fake Visa-format number (model can reason about it coherently)
        return f"4000-0000-0000-{h[:4]}"
    if "PHONE" in entity_type:
        return f"555-{h[:4]}"
    return f"[REDACT_{h}]"


@dataclass
class _TokenMap:
    mapping: dict[str, str] = field(default_factory=dict)  # token → original
    created: float = field(default_factory=time.time)

    def expired(self) -> bool:
        return time.time() - self.created > _TTL


_store: dict[str, _TokenMap] = {}


def redact(text: str, findings: list[dict], request_id: str) -> str:
    """
    Replace sensitive spans with stable HMAC tokens, accumulating into one
    per-request mapping so multiple messages (and unmask) share it.

    Overlapping findings break naive right-to-left replacement: a PROPRIETARY_CODE
    span is (0, len(text)) and overlaps every PII span, shifting offsets mid-loop
    and corrupting the result (unmask then can't round-trip). So we first reduce
    findings to a non-overlapping set (greedy, outermost span wins).
    ponytail: greedy selection is fine for prompt-sized text; no interval tree needed.
    """
    tmap = _store.get(request_id) or _TokenMap()
    spans = sorted(
        (
            (f["span"][0], f["span"][1], f["type"])
            for f in findings
            if 0 <= f["span"][0] < f["span"][1] <= len(text)
        ),
        key=lambda s: (s[0], -s[1]),  # by start; longer span first on a tie
    )
    chosen: list[tuple[int, int, str]] = []
    covered_to = 0
    for start, end, ftype in spans:
        if start >= covered_to:  # skip anything overlapping an already-kept span
            chosen.append((start, end, ftype))
            covered_to = end
    # Replace right-to-left so earlier offsets stay valid
    for start, end, ftype in sorted(chosen, reverse=True):
        original = text[start:end]
        token = _make_token(ftype, original)
        tmap.mapping[token] = original
        text = text[:start] + token + text[end:]
    _store[request_id] = tmap
    _purge()
    return text


def unmask(text: str, request_id: str) -> str:
    """Replace tokens with originals using the stored per-request mapping."""
    tmap = _store.get(request_id)
    if not tmap:
        return text
    for token, original in tmap.mapping.items():
        text = text.replace(token, original)
    return text


def get_mapping(request_id: str) -> dict[str, str]:
    """Return token→original mapping for a request (for testing / audit)."""
    tmap = _store.get(request_id)
    return dict(tmap.mapping) if tmap else {}


def _purge() -> None:
    expired = [k for k, v in _store.items() if v.expired()]
    for k in expired:
        del _store[k]
