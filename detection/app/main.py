import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException

from .crown import detect_crown, get_crown_terms, reload_terms
from .models import (
    CorpusUpdate,
    CrownJewelsUpdate,
    DetectRequest,
    DetectResponse,
    Finding,
    RoleOverrideCreate,
)
from .pii import detect_pii
from .policy import (
    get_role_overrides,
    make_decision,
    remove_role_override,
    set_role_override,
)
from .secrets import detect_secrets
from .similarity import add_many, add_to_corpus, clear_corpus, detect_similar

INTERNAL_API_KEY = os.environ.get("INTERNAL_API_KEY", "")


@asynccontextmanager
async def lifespan(app: FastAPI):
    from detection.corpus.sample import PROTECTED_SNIPPET

    add_to_corpus("corpus/sample::risk_score", PROTECTED_SNIPPET)
    yield


app = FastAPI(title="GenAI DLP Detection Service", lifespan=lifespan)


def require_internal_key(x_internal_key: str = Header(default="")) -> None:
    """Gate service-to-service endpoints. Open by default (INTERNAL_API_KEY
    unset) — set the same key on every service before exposing this beyond
    localhost, per .env.example / README."""
    if INTERNAL_API_KEY and x_internal_key != INTERNAL_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-Internal-Key")


@app.post("/detect", response_model=DetectResponse)
def detect(req: DetectRequest) -> DetectResponse:
    findings: list[Finding] = []
    findings.extend(detect_crown(req.text))
    findings.extend(detect_secrets(req.text))
    findings.extend(detect_pii(req.text))
    findings.extend(detect_similar(req.text))
    decision, redaction_map = make_decision(findings, req.destination, req.user_role)
    return DetectResponse(decision=decision, findings=findings, redaction_map=redaction_map)


# ── Internal endpoints — called by admin/ingestion over real HTTP so writes ────
# reach the actual running detection process (each container has its own
# module-level state; a direct Python import only shares state within one
# process, which is not what docker-compose's separate containers give you).

@app.get("/internal/crown-jewels", dependencies=[Depends(require_internal_key)])
def get_crown_jewels() -> dict:
    return {"terms": get_crown_terms()}


@app.put("/internal/crown-jewels", dependencies=[Depends(require_internal_key)])
def put_crown_jewels(body: CrownJewelsUpdate) -> dict:
    reload_terms(body.terms)
    return {"terms": get_crown_terms()}


@app.get("/internal/role-overrides", dependencies=[Depends(require_internal_key)])
def get_role_overrides_endpoint() -> dict:
    return {"overrides": get_role_overrides()}


@app.post("/internal/role-overrides", dependencies=[Depends(require_internal_key)])
def post_role_override(body: RoleOverrideCreate) -> dict:
    set_role_override(body.role, body.from_decision, body.to_decision)
    return {"overrides": get_role_overrides()}


@app.delete(
    "/internal/role-overrides/{role}/{from_decision}",
    dependencies=[Depends(require_internal_key)],
)
def delete_role_override(role: str, from_decision: str) -> dict:
    removed = remove_role_override(role, from_decision)
    return {"removed": removed, "overrides": get_role_overrides()}


@app.post("/internal/corpus", dependencies=[Depends(require_internal_key)])
def post_corpus(body: CorpusUpdate) -> dict:
    add_many(body.items)
    return {"added": len(body.items)}


@app.delete("/internal/corpus", dependencies=[Depends(require_internal_key)])
def delete_corpus() -> dict:
    clear_corpus()
    return {"cleared": True}
