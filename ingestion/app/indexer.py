"""
Indexer: pushes chunks to detection's LSH corpus over HTTP (not a Python
import — detection runs as its own container/process in docker-compose, so a
direct import would only ever update ingestion's own, separate copy of the
corpus and never the one actually checked on /detect).
Supports full index build (from walker) and delta update (single file).
"""
from __future__ import annotations

import logging
import os

import httpx

from .scrubber import paraphrase
from .walker import walk_repo

log = logging.getLogger(__name__)

DETECTION_URL = os.environ.get("DETECTION_URL", "http://localhost:8000")
INTERNAL_API_KEY = os.environ.get("INTERNAL_API_KEY", "")
_HEADERS = {"X-Internal-Key": INTERNAL_API_KEY} if INTERNAL_API_KEY else {}

# Optional: paraphrase each chunk via local Ollama before it's stored in
# detection's corpus, so the corpus itself doesn't retain raw proprietary
# source verbatim. Off by default — it's a real network call per chunk and
# will slow full-repo ingestion down considerably; abstraction already
# catches renamed copies without this.
SCRUBBER_ENABLED = os.environ.get("SCRUBBER_ENABLED", "false").lower() == "true"

# Track what's already indexed: key → True
_indexed: dict[str, bool] = {}


def _maybe_scrub(text: str) -> str:
    if not SCRUBBER_ENABLED:
        return text
    scrubbed, was_paraphrased = paraphrase(text)
    return scrubbed if was_paraphrased else text


async def _push_corpus(items: list[tuple[str, str]]) -> None:
    """POST (key, text) pairs to detection's /internal/corpus in one call —
    matches the old add_many() contract of one index rebuild, not one per item."""
    if not items:
        return
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.post(
            f"{DETECTION_URL}/internal/corpus", json={"items": items}, headers=_HEADERS
        )
        resp.raise_for_status()


async def ingest_repo(root: Path) -> dict:
    """
    Full index build from a repo root.
    Returns stats: {files, chunks, skipped}.
    """
    chunks = files = skipped = 0
    seen_files: set[str] = set()
    batch: list[tuple[str, str]] = []

    for key, text in walk_repo(root):
        file_part = key.split("::")[0]
        if file_part not in seen_files:
            seen_files.add(file_part)
            files += 1
        if not text.strip():
            skipped += 1
            continue
        batch.append((key, _maybe_scrub(text)))
        _indexed[key] = True
        chunks += 1

    await _push_corpus(batch)  # one index rebuild instead of one per chunk

    log.info("Ingested %d chunks from %d files (%d skipped) in %s", chunks, files, skipped, root)
    return {"files": files, "chunks": chunks, "skipped": skipped, "root": str(root)}


async def ingest_file(root: Path, rel_path: str) -> dict:
    """
    Delta update: re-index a single changed file.
    Used by webhook handler on push events.
    """
    from .walker import _py_chunks, is_boilerplate, _HAS_TREE_SITTER, _CODE_EXTS

    path = root / rel_path
    if not path.exists():
        return {"indexed": 0, "reason": "file_not_found"}

    if is_boilerplate(path.relative_to(root)):
        return {"indexed": 0, "reason": "boilerplate"}

    batch: list[tuple[str, str]] = []
    if path.suffix == ".py" and _HAS_TREE_SITTER:
        try:
            source = path.read_bytes()
            batch = [(key, _maybe_scrub(text)) for key, text in _py_chunks(source, rel_path)]
        except Exception as exc:
            return {"indexed": 0, "reason": str(exc)}
    elif path.suffix in _CODE_EXTS:
        text = path.read_text(encoding="utf-8", errors="replace")
        batch = [(rel_path, _maybe_scrub(text))]

    for key, _ in batch:
        _indexed[key] = True
    await _push_corpus(batch)

    return {"indexed": len(batch), "path": rel_path}


def index_status() -> dict:
    return {"total_chunks": len(_indexed)}
