"""
Audit log — content-redacted by default.
Logs: timestamp, request_id, stage, decision, finding TYPES.
Never logs raw prompt content or response content.
"""
import json
import os
import time
from collections import deque

_LOG_FILE = os.environ.get("AUDIT_LOG", "gateway/audit.jsonl")
_LOG_MAX_EVENTS = int(os.environ.get("LOG_MAX_EVENTS", "1000"))
_LOG_RETENTION_SECS = int(os.environ.get("LOG_RETENTION_HOURS", "72")) * 3600

# In-memory ring buffer — also mirrored to disk for persistence
_events: deque[dict] = deque(maxlen=_LOG_MAX_EVENTS)


def _prune() -> None:
    """Drop entries older than the retention window (oldest are at the left)."""
    cutoff = time.time() - _LOG_RETENTION_SECS
    while _events and _events[0]["ts"] < cutoff:
        _events.popleft()


def _flush() -> None:
    """Mirror the bounded, retention-pruned buffer to disk.
    ponytail: full rewrite keeps the disk file == in-memory (<= LOG_MAX_EVENTS and
    within retention) so the .jsonl can't grow forever. Switch to size-based
    rotation if write volume ever gets high."""
    try:
        d = os.path.dirname(_LOG_FILE)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(_LOG_FILE, "w", encoding="utf-8") as f:
            for e in _events:
                f.write(json.dumps(e) + "\n")
    except OSError:
        pass  # disk write failure doesn't break the request


def _load() -> None:
    """Load existing entries on startup so history survives a restart (still
    bounded + retention-pruned)."""
    try:
        with open(_LOG_FILE, encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if ln:
                    _events.append(json.loads(ln))
    except (OSError, json.JSONDecodeError):
        pass
    _prune()


_load()


def log_event(
    *,
    request_id: str,
    stage: str,
    decision: str,
    finding_types: list[str],
    model: str,
) -> None:
    """Record one event. Content-safe: no raw text ever written."""
    entry = {
        "ts": time.time(),
        "request_id": request_id,
        "stage": stage,
        "decision": decision,
        "finding_types": finding_types,  # types only, not values
        "model": model,
    }
    _events.append(entry)
    _prune()
    _flush()


def get_recent_events(n: int = 50) -> list[dict]:
    """Return last n events, newest first, pruned by retention window."""
    _prune()
    return [e for e in reversed(_events)][:n]
