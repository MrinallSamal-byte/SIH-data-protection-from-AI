"""
Ingestion service: FastAPI endpoints for full repo indexing and webhook-triggered re-index.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .indexer import ingest_repo, ingest_file, index_status

log = logging.getLogger(__name__)
app = FastAPI(title="DLP Ingestion Service")

_DEFAULT_ROOT = Path(os.environ.get("REPO_ROOT", "."))


class IngestRequest(BaseModel):
    root: str = ""  # defaults to REPO_ROOT env var


class WebhookPayload(BaseModel):
    root: str = ""
    changed_files: list[str]  # relative paths from repo root


@app.post("/ingest")
async def ingest(req: IngestRequest):
    root = Path(req.root) if req.root else _DEFAULT_ROOT
    if not root.exists():
        raise HTTPException(400, f"Root not found: {root}")
    stats = await ingest_repo(root)
    log.info("Ingestion complete: %s", stats)
    return stats


@app.post("/webhook")
async def webhook(payload: WebhookPayload):
    root = Path(payload.root) if payload.root else _DEFAULT_ROOT
    results = []
    for rel in payload.changed_files:
        result = await ingest_file(root, rel)
        results.append({"file": rel, **result})
    return {"updated": results}


@app.get("/status")
def status():
    return index_status()
