from __future__ import annotations

import io
import keyword
import logging
import re
import tokenize as _tokenize

from .models import Finding

log = logging.getLogger(__name__)

try:
    from datasketch import MinHash, MinHashLSHEnsemble
    _HAS_DATASKETCH = True
except ImportError:  # pragma: no cover
    # datasketch pulls in scipy (~100MB+), which alone can blow past a
    # constrained serverless function's bundle size limit. It's dropped from
    # the Vercel deployment's dependency list for exactly that reason — Docker
    # keeps it. Proprietary-code similarity detection becomes a no-op instead
    # of crashing the whole detection service at import time.
    log.warning("datasketch not installed — proprietary-code similarity detection disabled")
    _HAS_DATASKETCH = False

_NUM_PERM = 128
_THRESHOLD = 0.3   # containment: 30% of abstract shingles overlap
_SHINGLE_SIZE = 5  # 5-gram abstract tokens: specific enough to avoid FPs on generic code
_MIN_SHINGLES = 6  # skip very short snippets (< ~10 abstract tokens)
# ponytail: in-memory corpus; add Redis-backed persistence in Stage 3

_corpus: list[tuple[str, str]] = []
_lsh: MinHashLSHEnsemble | None = None


def _abstract(code: str) -> str:
    """
    Replace user-defined identifiers with VAR and number literals with NUM.
    Makes renamed/reformatted copies hash the same as originals.
    Falls back to raw text if input is not valid Python.
    """
    parts: list[str] = []
    try:
        for tok in _tokenize.generate_tokens(io.StringIO(code).readline):
            tt = tok.type
            if tt == _tokenize.NAME:
                parts.append("KW" if keyword.iskeyword(tok.string) else "VAR")
            elif tt == _tokenize.OP:
                parts.append(tok.string)
            elif tt == _tokenize.NUMBER:
                parts.append("NUM")
            elif tt == _tokenize.STRING:
                parts.append("STR")
            # skip COMMENT, NEWLINE, INDENT, DEDENT, ENDMARKER, FSTRING_*
    except Exception:
        # tokenize.TokenError in Python 3.14+; tokenize.TokenizeError removed
        return code
    result = " ".join(parts)
    return result if result.strip() else code


def _normalize(text: str) -> str:
    text = re.sub(r"#[^\n]*|//[^\n]*|/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"\s+", " ", text).strip().lower()
    return _abstract(text)


def _shingles(text: str) -> set[str]:
    tokens = text.split()
    if len(tokens) < _SHINGLE_SIZE:
        return set()
    return {" ".join(tokens[i : i + _SHINGLE_SIZE]) for i in range(len(tokens) - _SHINGLE_SIZE + 1)}


def _minhash(sh: set[str]) -> MinHash:
    m = MinHash(num_perm=_NUM_PERM)
    for s in sh:
        m.update(s.encode("utf-8"))
    return m


def _rebuild() -> None:
    global _lsh
    if not _HAS_DATASKETCH:
        return
    entries = []
    for key, text in _corpus:
        sh = _shingles(_normalize(text))
        if sh:
            entries.append((key, _minhash(sh), len(sh)))
    if entries:
        # ponytail: num_part=8 default; increase if recall suffers on large corpus
        _lsh = MinHashLSHEnsemble(threshold=_THRESHOLD, num_perm=_NUM_PERM, num_part=8)
        _lsh.index(entries)


def add_to_corpus(key: str, text: str, rebuild: bool = True) -> None:
    _corpus.append((key, text))
    if rebuild:
        _rebuild()


def add_many(items: list[tuple[str, str]]) -> None:
    """Bulk-add (key, text) pairs, rebuilding the index ONCE — O(n) vs O(n^2)
    when ingesting a whole repo through add_to_corpus per chunk."""
    _corpus.extend(items)
    _rebuild()


def clear_corpus() -> None:
    global _lsh
    _corpus.clear()
    _lsh = None


def detect_similar(text: str) -> list[Finding]:
    if _lsh is None:
        return []
    normalized = _normalize(text)
    sh = _shingles(normalized)
    if len(sh) < _MIN_SHINGLES:
        return []
    m = _minhash(sh)
    try:
        matches = list(_lsh.query(m, len(sh)))
    except Exception:
        return []
    if not matches:
        return []
    return [Finding(type="PROPRIETARY_CODE", span=(0, len(text)), score=0.8, severity="MEDIUM")]
