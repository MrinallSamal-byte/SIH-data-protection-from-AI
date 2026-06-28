"""
Tests for ingestion indexer:
- renamed copy is detected after repo ingest
- webhook delta update adds a new file
- index_status reflects chunk count
"""
import pytest
from pathlib import Path

from detection.app.similarity import clear_corpus, detect_similar
from detection.corpus.sample import PROTECTED_SNIPPET, RENAMED_SNIPPET
from ingestion.app.indexer import ingest_repo, ingest_file, index_status, _indexed


@pytest.fixture(autouse=True)
def clean_corpus():
    clear_corpus()
    _indexed.clear()
    yield
    clear_corpus()
    _indexed.clear()


def _make_py_file(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


def test_renamed_copy_caught_after_ingest(tmp_path):
    """After ingesting PROTECTED_SNIPPET, RENAMED_SNIPPET must be flagged PROPRIETARY_CODE."""
    # Write protected snippet as a proper file (>64 bytes)
    _make_py_file(tmp_path, "risk.py", "import time\n\n" + PROTECTED_SNIPPET)

    stats = ingest_repo(tmp_path)
    assert stats["chunks"] >= 1

    findings = detect_similar(RENAMED_SNIPPET)
    assert any(f.type == "PROPRIETARY_CODE" for f in findings), (
        "RENAMED_SNIPPET not detected — abstract tokenization or MinHash failed"
    )


def test_boilerplate_excluded_from_ingest(tmp_path):
    """Files under node_modules must not appear in the index."""
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "lib.js").write_text("x" * 200, encoding="utf-8")

    stats = ingest_repo(tmp_path)
    assert stats["chunks"] == 0
    assert all("node_modules" not in k for k in _indexed)


def test_webhook_delta_update(tmp_path):
    """Webhook ingest_file should add a single file's chunks to the index."""
    # Start with empty index
    assert index_status()["total_chunks"] == 0

    _make_py_file(tmp_path, "new_file.py", "import time\n\n" + PROTECTED_SNIPPET)
    result = ingest_file(tmp_path, "new_file.py")

    assert result["indexed"] >= 1
    assert index_status()["total_chunks"] >= 1


def test_webhook_nonexistent_file(tmp_path):
    result = ingest_file(tmp_path, "does_not_exist.py")
    assert result["indexed"] == 0
    assert "reason" in result


def test_webhook_boilerplate_skipped(tmp_path):
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "lib.js").write_text("x" * 200, encoding="utf-8")
    result = ingest_file(tmp_path, "node_modules/lib.js")
    assert result["indexed"] == 0


def test_index_status_counts_chunks(tmp_path):
    _make_py_file(tmp_path, "a.py", "import time\n\n" + PROTECTED_SNIPPET)
    stats = ingest_repo(tmp_path)
    status = index_status()
    assert status["total_chunks"] == stats["chunks"]
