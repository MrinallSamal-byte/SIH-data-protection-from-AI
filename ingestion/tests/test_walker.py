"""Tests for ingestion walker: boilerplate exclusion and tree-sitter chunking."""
from pathlib import Path
import pytest
from ingestion.app.walker import is_boilerplate, walk_repo, _HAS_TREE_SITTER


@pytest.mark.parametrize("rel, expected", [
    ("node_modules/lodash/index.js", True),
    (".git/config", True),
    ("vendor/lib.py", True),
    (".venv/site-packages/foo.py", True),
    ("dist/bundle.min.js", True),
    ("static/app.min.css", True),
    ("package-lock.json", True),
    ("poetry.lock", True),
    ("src/app.py", False),
    ("lib/helper.js", False),
    ("README.md", False),
])
def test_is_boilerplate(rel, expected):
    assert is_boilerplate(Path(rel)) == expected


def test_walk_skips_tiny_and_boilerplate(tmp_path):
    # small file (<64 bytes) should be skipped
    (tmp_path / "tiny.py").write_text("x=1\n", encoding="utf-8")
    # boilerplate dir
    bp = tmp_path / "node_modules"
    bp.mkdir()
    (bp / "lib.js").write_text("a" * 100, encoding="utf-8")
    # real file (>=64 bytes)
    (tmp_path / "real.py").write_text("def foo():\n    return " + "1 " * 40 + "\n", encoding="utf-8")

    keys = [k for k, _ in walk_repo(tmp_path)]
    assert not any("node_modules" in k for k in keys)
    assert not any("tiny.py" in k for k in keys)
    assert any("real.py" in k for k in keys)


@pytest.mark.skipif(not _HAS_TREE_SITTER, reason="tree-sitter not installed")
def test_py_file_chunked_by_function(tmp_path):
    # Each function is padded to ensure the file exceeds the 64-byte minimum
    src = """\
def alpha(x, y, z):
    # compute something non-trivial
    result = x * y + z * (x - y)
    return result if result > 0 else -result


def beta(a, b, c):
    # different logic
    total = sum([a, b, c])
    return total / max(a, 1)
"""
    (tmp_path / "funcs.py").write_text(src, encoding="utf-8")
    chunks = list(walk_repo(tmp_path))
    keys = [k for k, _ in chunks]
    # each function should be its own chunk
    assert sum("function_definition" in k for k in keys) == 2, f"keys={keys}"
    # text of each chunk should not contain the other function name
    texts = {k: t for k, t in chunks}
    alpha_key = next(k for k in keys if "function_definition" in k and "L1" in k)
    assert "def alpha" in texts[alpha_key]
    assert "def beta" not in texts[alpha_key]


def test_non_python_whole_file(tmp_path):
    js = "function greet(name) { return 'hello ' + name.repeat(5); } " * 5
    (tmp_path / "greet.js").write_text(js, encoding="utf-8")
    chunks = list(walk_repo(tmp_path))
    assert len(chunks) == 1
    assert chunks[0][0] == "greet.js"
