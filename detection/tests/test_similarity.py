from detection.app.similarity import detect_similar
from detection.corpus.sample import PROTECTED_SNIPPET, RENAMED_SNIPPET


# ── Positives ──────────────────────────────────────────────────────────────────

def test_exact_match_detected():
    results = detect_similar(PROTECTED_SNIPPET)
    assert any("PROPRIETARY" in f.type for f in results)


def test_renamed_copy_detected():
    # Variable names changed, same algorithmic logic — should still be caught
    results = detect_similar(RENAMED_SNIPPET)
    assert any("PROPRIETARY" in f.type for f in results), (
        "Renamed/reformatted copy was NOT caught — increase corpus or lower threshold"
    )


# ── Negatives ──────────────────────────────────────────────────────────────────

def test_react_component_not_flagged():
    code = (
        "import React from 'react';\n"
        "function Button({ label, onClick }) {\n"
        "  return <button onClick={onClick}>{label}</button>;\n"
        "}\nexport default Button;\n"
    )
    results = detect_similar(code)
    assert results == [], f"False positive on React: {results}"


def test_plain_prose_not_flagged():
    results = detect_similar("The weather is sunny in San Francisco today.")
    assert results == []


def test_sql_not_flagged():
    results = detect_similar("SELECT id, name FROM users WHERE active = true LIMIT 100;")
    assert results == []


# ── Graceful degradation without datasketch ────────────────────────────────────
# datasketch (and its scipy dependency) is intentionally excluded from the
# Vercel deployment's dependency list to stay under the platform's function
# size cap — see pyproject.toml. This must degrade to a no-op, not crash the
# whole detection service at import time.

def test_detect_similar_is_noop_without_datasketch(monkeypatch):
    import detection.app.similarity as sim

    monkeypatch.setattr(sim, "_HAS_DATASKETCH", False)
    monkeypatch.setattr(sim, "_lsh", None)
    sim.add_to_corpus("k", PROTECTED_SNIPPET)  # must not raise
    assert sim.detect_similar(RENAMED_SNIPPET) == []
