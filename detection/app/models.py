from pydantic import BaseModel, Field

# Presidio/spaCy analysis is CPU-heavy per call; cap payload size so a large
# or repeated request can't be used as a cheap DoS vector against /detect.
MAX_TEXT_LENGTH = 50_000


class Finding(BaseModel):
    type: str
    span: tuple[int, int]
    score: float
    severity: str  # HIGH | MEDIUM | LOW


class DetectRequest(BaseModel):
    text: str = Field(max_length=MAX_TEXT_LENGTH)
    destination: str = "external"  # "sanctioned" | "external"
    user_role: str = "default"


class DetectResponse(BaseModel):
    decision: str  # ALLOW | WARN | REDACT | JUSTIFY | BLOCK
    findings: list[Finding]
    redaction_map: dict[str, str]


# ── Internal (service-to-service) request bodies ──────────────────────────────

class CrownJewelsUpdate(BaseModel):
    terms: list[str]


class RoleOverrideCreate(BaseModel):
    role: str
    from_decision: str
    to_decision: str


class CorpusUpdate(BaseModel):
    items: list[tuple[str, str]]  # (key, text) pairs
