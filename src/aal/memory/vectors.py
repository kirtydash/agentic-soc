"""Vector memory for incident summaries ("have we seen something like this before?").

Embeddings come from a stateless hashing vectorizer: deterministic, offline, no model download,
and the same text always maps to the same vector in every process. It captures lexical
similarity (tools, techniques, paths), which is what analysts search past incidents by.
Swapping in a neural embedding model only means replacing `embed()`.
"""

from __future__ import annotations

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer

_VEC = HashingVectorizer(
    n_features=2**12, alternate_sign=False, norm="l2", ngram_range=(1, 2),
    token_pattern=r"(?u)\b[\w.\-]{2,}\b",
)


def embed(text: str) -> np.ndarray:
    return _VEC.transform([text]).toarray()[0].astype(np.float32)


def to_blob(v: np.ndarray) -> bytes:
    return v.astype(np.float32).tobytes()


def from_blob(b: bytes) -> np.ndarray:
    return np.frombuffer(b, dtype=np.float32)
