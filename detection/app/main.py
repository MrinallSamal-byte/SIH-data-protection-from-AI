from contextlib import asynccontextmanager

from fastapi import FastAPI

from .crown import detect_crown
from .models import DetectRequest, DetectResponse, Finding
from .pii import detect_pii
from .policy import make_decision
from .secrets import detect_secrets
from .similarity import add_to_corpus, detect_similar


@asynccontextmanager
async def lifespan(app: FastAPI):
    from detection.corpus.sample import PROTECTED_SNIPPET

    add_to_corpus("corpus/sample::risk_score", PROTECTED_SNIPPET)
    yield


app = FastAPI(title="GenAI DLP Detection Service", lifespan=lifespan)


@app.post("/detect", response_model=DetectResponse)
def detect(req: DetectRequest) -> DetectResponse:
    findings: list[Finding] = []
    findings.extend(detect_crown(req.text))
    findings.extend(detect_secrets(req.text))
    findings.extend(detect_pii(req.text))
    findings.extend(detect_similar(req.text))
    decision, redaction_map = make_decision(findings, req.destination, req.user_role)
    return DetectResponse(decision=decision, findings=findings, redaction_map=redaction_map)
