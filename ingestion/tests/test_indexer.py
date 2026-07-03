"""
Tests for ingestion indexer:
- renamed copy is detected after repo ingest, pushed over real HTTP to
  detection's actual corpus (indexer.py talks to detection via httpx now,
  not a Python import) — routed in-process via ASGITransport, same technique
  e2e/smoke_test.py uses for gateway -> detection.
- webhook delta update adds a new file
- index_status reflects chunk count
"""
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from detection.app.main import app as _detection_app
from detection.app.similarity import clear_corpus, detect_similar
from detection.corpus.sample import PROTECTED_SNIPPET, RENAMED_SNIPPET
from ingestion.app.indexer import _indexed, ingest_file, ingest_repo, index_status


class _DetectionTransport(httpx.AsyncClient):
    """Drop-in for httpx.AsyncClient that routes to the real detection ASGI app."""
    def __init__(self, **kwargs):
        kwargs.pop("timeout", None)
        super().__init__(
            transport=httpx.ASGITransport(app=_detection_app),
            base_url="http://localhost:8000",
            **kwargs,
        )


@pytest.fixture(autouse=True)
def clean_corpus():
    clear_corpus()
    _indexed.clear()
    yield
    clear_corpus()
    _indexed.clear()


@pytest.fixture(autouse=True)
def route_to_real_detection():
    with patch("ingestion.app.indexer.httpx.AsyncClient", _DetectionTransport):
        yield


def _make_py_file(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


@pytest.mark.asyncio
async def test_renamed_copy_caught_after_ingest(tmp_path):
    """After ingesting PROTECTED_SNIPPET over HTTP, detection's REAL corpus
    must contain it — RENAMED_SNIPPET must be flagged PROPRIETARY_CODE."""
    _make_py_file(tmp_path, "risk.py", "import time\n\n" + PROTECTED_SNIPPET)

    stats = await ingest_repo(tmp_path)
    assert stats["chunks"] >= 1

    findings = detect_similar(RENAMED_SNIPPET)
    assert any(f.type == "PROPRIETARY_CODE" for f in findings), (
        "RENAMED_SNIPPET not detected — HTTP push to detection's corpus failed silently"
    )


@pytest.mark.asyncio
async def test_boilerplate_excluded_from_ingest(tmp_path):
    """Files under node_modules must not appear in the index."""
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "lib.js").write_text("x" * 200, encoding="utf-8")

    stats = await ingest_repo(tmp_path)
    assert stats["chunks"] == 0
    assert all("node_modules" not in k for k in _indexed)


@pytest.mark.asyncio
async def test_webhook_delta_update(tmp_path):
    """Webhook ingest_file should add a single file's chunks to the index."""
    assert index_status()["total_chunks"] == 0

    _make_py_file(tmp_path, "new_file.py", "import time\n\n" + PROTECTED_SNIPPET)
    result = await ingest_file(tmp_path, "new_file.py")

    assert result["indexed"] >= 1
    assert index_status()["total_chunks"] >= 1


@pytest.mark.asyncio
async def test_webhook_nonexistent_file(tmp_path):
    result = await ingest_file(tmp_path, "does_not_exist.py")
    assert result["indexed"] == 0
    assert "reason" in result


@pytest.mark.asyncio
async def test_webhook_boilerplate_skipped(tmp_path):
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "lib.js").write_text("x" * 200, encoding="utf-8")
    result = await ingest_file(tmp_path, "node_modules/lib.js")
    assert result["indexed"] == 0


@pytest.mark.asyncio
async def test_index_status_counts_chunks(tmp_path):
    _make_py_file(tmp_path, "a.py", "import time\n\n" + PROTECTED_SNIPPET)
    stats = await ingest_repo(tmp_path)
    status = index_status()
    assert status["total_chunks"] == stats["chunks"]


@pytest.mark.asyncio
async def test_scrubber_paraphrase_used_when_enabled(tmp_path, monkeypatch):
    """When SCRUBBER_ENABLED is set, chunks are paraphrased before being pushed."""
    import ingestion.app.indexer as indexer_mod

    monkeypatch.setattr(indexer_mod, "SCRUBBER_ENABLED", True)
    monkeypatch.setattr(
        indexer_mod, "paraphrase", lambda text: (f"# [DLP-PARAPHRASED]\n{text}", True)
    )

    _make_py_file(tmp_path, "a.py", "import time\n\n" + PROTECTED_SNIPPET)
    stats = await ingest_repo(tmp_path)
    assert stats["chunks"] >= 1
    # Still detected — abstraction normalizes identifiers regardless of paraphrase
    findings = detect_similar(RENAMED_SNIPPET)
    assert any(f.type == "PROPRIETARY_CODE" for f in findings)


@pytest.mark.asyncio
async def test_scrubber_not_used_by_default(tmp_path, monkeypatch):
    """SCRUBBER_ENABLED defaults to False — paraphrase() must not be called."""
    import ingestion.app.indexer as indexer_mod

    called = []
    monkeypatch.setattr(indexer_mod, "paraphrase", lambda text: called.append(text) or (text, True))

    _make_py_file(tmp_path, "a.py", "import time\n\n" + PROTECTED_SNIPPET)
    await ingest_repo(tmp_path)
    assert called == []
