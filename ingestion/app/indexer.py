"""
Indexer: calls similarity module to add chunks to the LSH corpus.
Supports full index build (from walker) and delta update (single file).
"""
from __future__ import annotations

import logging
from pathlib import Path

from detection.app.similarity import add_to_corpus, add_many, clear_corpus
from .walker import walk_repo

log = logging.getLogger(__name__)

# Track what's already indexed: key → True
_indexed: dict[str, bool] = {}


def ingest_repo(root: Path) -> dict:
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
        batch.append((key, text))
        _indexed[key] = True
        chunks += 1

    if batch:
        add_many(batch)  # one index rebuild instead of one per chunk

    log.info("Ingested %d chunks from %d files (%d skipped) in %s", chunks, files, skipped, root)
    return {"files": files, "chunks": chunks, "skipped": skipped, "root": str(root)}


def ingest_file(root: Path, rel_path: str) -> dict:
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

    chunks_added = 0
    if path.suffix == ".py" and _HAS_TREE_SITTER:
        try:
            source = path.read_bytes()
            for key, text in _py_chunks(source, rel_path):
                add_to_corpus(key, text)
                _indexed[key] = True
                chunks_added += 1
        except Exception as exc:
            return {"indexed": 0, "reason": str(exc)}
    elif path.suffix in _CODE_EXTS:
        text = path.read_text(encoding="utf-8", errors="replace")
        add_to_corpus(rel_path, text)
        _indexed[rel_path] = True
        chunks_added = 1

    return {"indexed": chunks_added, "path": rel_path}


def index_status() -> dict:
    return {"total_chunks": len(_indexed)}
