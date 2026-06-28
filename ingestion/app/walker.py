"""
Repo walker: read-only traversal, boilerplate/vendor/generated file exclusion,
code chunked by function/class using tree-sitter.

ponytail: tree-sitter for Python files; other extensions get whole-file chunks.
Boilerplate exclusion: skip well-known generated/vendored paths and tiny files.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

try:
    from tree_sitter import Language, Parser
    import tree_sitter_python as tspython

    _PY_LANG = Language(tspython.language())
    _parser = Parser(_PY_LANG)
    _HAS_TREE_SITTER = True
except Exception:  # pragma: no cover
    _HAS_TREE_SITTER = False

# Patterns for paths to skip — vendor, generated, boilerplate
_SKIP_DIRS = {
    ".git", ".hg", "node_modules", "vendor", ".venv", "venv", "__pycache__",
    "dist", "build", ".next", ".nuxt", "coverage", ".mypy_cache", ".pytest_cache",
}
_SKIP_GLOBS = [
    r".*\.min\.(js|css)$",       # minified
    r".*\.map$",                  # source maps
    r".*\.lock$",                 # lock files (package-lock.json, Pipfile.lock)
    r".*\.pb$",                   # protobuf binaries
    r"package-lock\.json$",
    r"yarn\.lock$",
    r"poetry\.lock$",
    r"Pipfile\.lock$",
]
_SKIP_RE = re.compile("|".join(_SKIP_GLOBS), re.IGNORECASE)

_MIN_BYTES = 64    # skip near-empty files
_MAX_BYTES = 500_000  # skip huge files (generated data, etc.)

_CODE_EXTS = {".py", ".js", ".ts", ".go", ".java", ".rb", ".rs", ".cpp", ".c", ".cs"}


def is_boilerplate(path: Path) -> bool:
    """Return True if this path should be excluded from indexing."""
    for part in path.parts:
        if part in _SKIP_DIRS or part.startswith("."):
            return True
    return bool(_SKIP_RE.search(path.name))


def _py_chunks(source: bytes, asset_id: str) -> list[tuple[str, str]]:
    """
    Split a Python file into function/class-level chunks using tree-sitter.
    Returns [(chunk_key, chunk_text), ...]
    """
    tree = _parser.parse(source)
    chunks = []
    src = source.decode("utf-8", errors="replace")

    def visit(node):
        if node.type in ("function_definition", "class_definition"):
            start = node.start_byte
            end = node.end_byte
            text = source[start:end].decode("utf-8", errors="replace")
            line = node.start_point[0] + 1
            chunks.append((f"{asset_id}::{node.type}@L{line}", text))
            return  # don't recurse into nested functions (they'll be part of parent)
        for child in node.children:
            visit(child)

    visit(tree.root_node)
    # Fall back to whole file if no chunks found (e.g. pure script)
    if not chunks:
        chunks.append((f"{asset_id}::module", src))
    return chunks


def walk_repo(root: Path) -> Iterator[tuple[str, str]]:
    """
    Walk a repo root, yielding (asset_key, text_chunk) for each indexable chunk.
    Skips boilerplate/vendor/generated files.
    """
    root = root.resolve()
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if is_boilerplate(path.relative_to(root)):
            continue
        size = path.stat().st_size
        if size < _MIN_BYTES or size > _MAX_BYTES:
            continue

        asset_id = str(path.relative_to(root)).replace("\\", "/")

        if path.suffix == ".py" and _HAS_TREE_SITTER:
            try:
                source = path.read_bytes()
                yield from _py_chunks(source, asset_id)
                continue
            except Exception:
                pass  # fall through to whole-file

        if path.suffix in _CODE_EXTS or path.suffix in {".md", ".txt", ".rst"}:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                yield (asset_id, text)
            except Exception:
                pass
