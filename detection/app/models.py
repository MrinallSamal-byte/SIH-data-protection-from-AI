from pydantic import BaseModel


class Finding(BaseModel):
    type: str
    span: tuple[int, int]
    score: float
    severity: str  # HIGH | MEDIUM | LOW


class DetectRequest(BaseModel):
    text: str
    destination: str = "external"  # "sanctioned" | "external"
    user_role: str = "default"


class DetectResponse(BaseModel):
    decision: str  # ALLOW | WARN | REDACT | JUSTIFY | BLOCK
    findings: list[Finding]
    redaction_map: dict[str, str]
