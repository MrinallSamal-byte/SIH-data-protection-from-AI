import os
import re

from .models import Finding

# ponytail: stdlib re alternation instead of ahocorasick; upgrade if list > 1000 terms
_DEFAULT_TERMS = [
    "internal-prod-api.company.com",
    "PROJECT_PHOENIX",
    "customer_db_prod",
]


def _build_pattern(terms: list[str]) -> re.Pattern | None:
    filtered = [t for t in terms if t]
    if not filtered:
        return None
    # \b boundaries so a term doesn't match inside a larger word
    # (e.g. "customer_db_prod" must not fire on "customer_db_production").
    return re.compile("|".join(rf"\b{re.escape(t)}\b" for t in filtered), re.IGNORECASE)


def _load_terms() -> list[str]:
    env_val = os.environ.get("CROWN_JEWELS", "")
    if env_val:
        return [t.strip() for t in env_val.split(",") if t.strip()]
    return list(_DEFAULT_TERMS)


_crown_terms: list[str] = _load_terms()
_pattern: re.Pattern | None = _build_pattern(_crown_terms)


def get_crown_terms() -> list[str]:
    return list(_crown_terms)


def reload_terms(terms: list[str] | None = None) -> None:
    """Reload crown jewels list (called by admin UI in Stage 4)."""
    global _crown_terms, _pattern
    _crown_terms = terms if terms is not None else _load_terms()
    _pattern = _build_pattern(_crown_terms)


def detect_crown(text: str) -> list[Finding]:
    if _pattern is None:
        return []
    return [
        Finding(type="CROWN_JEWEL", span=(m.start(), m.end()), score=1.0, severity="HIGH")
        for m in _pattern.finditer(text)
    ]
