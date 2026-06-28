from .models import Finding

# BLOCK is always enforced regardless of role (crown jewels + high secrets)
_FLOOR = "BLOCK"

# strictness order, used to stop role overrides weakening enforced tiers
_RANK = {"ALLOW": 0, "WARN": 1, "JUSTIFY": 2, "REDACT": 3, "BLOCK": 4}

# Per-role decision overrides: role -> {from_decision -> to_decision}
# Example: {"trusted_partner": {"JUSTIFY": "ALLOW"}}
_ROLE_OVERRIDES: dict[str, dict[str, str]] = {}


def set_role_override(role: str, from_decision: str, to_decision: str) -> None:
    _ROLE_OVERRIDES.setdefault(role, {})[from_decision] = to_decision


def remove_role_override(role: str, from_decision: str) -> bool:
    overrides = _ROLE_OVERRIDES.get(role)
    if overrides and from_decision in overrides:
        del overrides[from_decision]
        if not overrides:
            del _ROLE_OVERRIDES[role]
        return True
    return False


def get_role_overrides() -> dict[str, dict[str, str]]:
    return {r: dict(v) for r, v in _ROLE_OVERRIDES.items()}


def make_decision(
    findings: list[Finding],
    destination: str = "external",
    role: str = "default",
) -> tuple[str, dict[str, str]]:
    """
    Priority: BLOCK > REDACT > JUSTIFY > WARN > ALLOW
    BLOCK is always enforced regardless of role override (security floor).
    redaction_map is populated by the gateway (Stage 1), empty here.
    """
    if not findings:
        return "ALLOW", {}

    redaction_map: dict[str, str] = {}

    has_crown = any("CROWN_JEWEL" in f.type for f in findings)
    has_high_secret = any("SECRET" in f.type and f.severity == "HIGH" for f in findings)
    has_pii = any("PII_" in f.type for f in findings)
    has_medium_secret = any("SECRET" in f.type and f.severity == "MEDIUM" for f in findings)
    has_proprietary = any("PROPRIETARY" in f.type for f in findings)

    if has_crown or has_high_secret:
        return "BLOCK", redaction_map
    if has_pii or has_medium_secret:
        decision = "REDACT"
    elif has_proprietary:
        decision = "JUSTIFY"
    else:
        decision = "WARN"

    # Apply role override (BLOCK floor is already handled above)
    base = decision
    decision = _ROLE_OVERRIDES.get(role, {}).get(decision, decision)
    # A role override may relax the discretionary tiers (JUSTIFY/WARN) but must
    # never weaken REDACT (PII/secrets) below REDACT — only strengthen it.
    if base == "REDACT" and _RANK[decision] < _RANK["REDACT"]:
        decision = base
    # On an unsanctioned destination (e.g. a public AI website) the enforcement
    # point cannot redact in-line — the only safe action is to block. Sanctioned
    # traffic (the gateway) keeps REDACT because the gateway redacts before forwarding.
    if destination != "sanctioned" and decision == "REDACT":
        decision = "BLOCK"
    return decision, redaction_map
