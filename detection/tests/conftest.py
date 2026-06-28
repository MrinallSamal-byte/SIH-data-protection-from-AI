import pytest

from detection.app.similarity import add_to_corpus, clear_corpus
from detection.corpus.sample import PROTECTED_SNIPPET


@pytest.fixture(autouse=True)
def seed_corpus():
    clear_corpus()
    add_to_corpus("corpus/sample::risk_score", PROTECTED_SNIPPET)
    yield
    clear_corpus()
