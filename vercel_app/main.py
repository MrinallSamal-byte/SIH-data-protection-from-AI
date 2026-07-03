"""Single-ASGI entrypoint used by Vercel.

The local/Docker topology still runs detection, gateway, ingestion, and admin
as separate services. Vercel needs one FastAPI app, so this wrapper combines
the existing route tables and makes default service URLs point back at the
current deployment when running on Vercel.
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI


def _normalize_url(value: str) -> str:
    value = value.strip().rstrip("/")
    if value.startswith(("http://", "https://")):
        return value
    return f"https://{value}"


def _same_deployment_url() -> str | None:
    explicit = os.environ.get("SELF_BASE_URL") or os.environ.get("PUBLIC_BASE_URL")
    if explicit:
        return _normalize_url(explicit)

    if not os.environ.get("VERCEL"):
        return None

    host = os.environ.get("VERCEL_URL") or os.environ.get("VERCEL_PROJECT_PRODUCTION_URL")
    return _normalize_url(host) if host else None


def _configure_vercel_service_urls() -> None:
    base_url = _same_deployment_url()
    if not base_url:
        return

    for name in ("DETECTION_URL", "GATEWAY_URL", "INGESTION_URL"):
        current = os.environ.get(name, "")
        if not current or current.startswith("http://localhost") or current.startswith("https://localhost"):
            os.environ[name] = base_url


def _configure_vercel_spacy_model() -> None:
    """Default to pattern-only PII detection on Vercel unless SPACY_MODEL is
    explicitly set. Docker has an explicit `spacy download` build step; Vercel
    doesn't, and a serverless function's runtime filesystem/network isn't a
    safe place to lazily download a model on cold start."""
    if os.environ.get("VERCEL") and not os.environ.get("SPACY_MODEL"):
        os.environ["SPACY_MODEL"] = "blank"


_configure_vercel_service_urls()
_configure_vercel_spacy_model()

from admin.app.main import app as admin_app  # noqa: E402
from admin.app.main import require_admin_auth  # noqa: E402
from detection.app.main import app as detection_app  # noqa: E402
from detection.app.similarity import add_to_corpus  # noqa: E402
from detection.corpus.sample import PROTECTED_SNIPPET  # noqa: E402
from gateway.app.main import app as gateway_app  # noqa: E402
from ingestion.app.main import app as ingestion_app  # noqa: E402


@asynccontextmanager
async def lifespan(app: FastAPI):
    add_to_corpus("corpus/sample::risk_score", PROTECTED_SNIPPET)
    yield


app = FastAPI(
    title="GenAI DLP System",
    version="1.0",
    lifespan=lifespan,
)

app.include_router(detection_app.router)
app.include_router(gateway_app.router)
app.include_router(ingestion_app.router)
app.include_router(admin_app.router, dependencies=[Depends(require_admin_auth)])


@app.get("/healthz", include_in_schema=False)
def healthz() -> dict[str, str]:
    return {"status": "ok"}
