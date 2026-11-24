"""Deterministic retrieval adapters: hashed embeddings and an in-process index.

These implement the S05 retrieval ports for deterministic mode (ADR-007 §6).

* ``HashedEmbedder`` maps text to a fixed-size vector with feature hashing
  over normalized word tokens and adjacent-word pairs. It is reproducible and
  needs no model, keys, or network. It measures lexical overlap, so its
  quality is NOT representative of live embeddings (S10).
* ``InMemoryKnowledgeIndex`` is partitioned by tenant. ``search`` selects the
  tenant's chunks whose access label is permitted **before** computing any
  similarity, so a foreign or unpermitted chunk is never scored, ranked,
  counted, or truncated (filter-before-rank, RAG-02).
"""

import hashlib
import itertools
import math
import re
from collections.abc import Callable, Sequence
from threading import Lock

from track2.ports import KnowledgeChunk, ScoredChunk

Vector = tuple[float, ...]
Similarity = Callable[[Vector, Vector], float]

_TOKEN = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    [
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "how",
        "i",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "our",
        "the",
        "their",
        "then",
        "this",
        "to",
        "was",
        "we",
        "what",
        "when",
        "which",
        "with",
        "you",
        "your",
        "do",
        "does",
        "should",
        "can",
    ]
)


def tokens(text: str) -> list[str]:
    """Return normalized content tokens (lowercase, stopwords and plurals removed)."""
    words = []
    for word in _TOKEN.findall(text.lower()):
        if word in _STOPWORDS:
            continue
        if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
            word = word[:-1]
        words.append(word)
    return words


def cosine(left: Vector, right: Vector) -> float:
    """Cosine similarity of two already-normalized vectors."""
    return float(sum(a * b for a, b in zip(left, right, strict=True)))


class HashedEmbedder:
    """Deterministic feature-hashing embedder (no model, no network)."""

    def __init__(self, dimension: int = 512) -> None:
        """Create an embedder producing ``dimension``-sized unit vectors."""
        if isinstance(dimension, bool) or not isinstance(dimension, int):
            raise TypeError("dimension must be an integer")
        if not 16 <= dimension <= 4096:
            raise ValueError("dimension must be between 16 and 4096")
        self._dimension = dimension

    @property
    def dimension(self) -> int:
        """Vector dimension."""
        return self._dimension

    def embed(self, text: str) -> Vector:
        """Embed text as an L2-normalized hashed bag of words and word pairs."""
        words = tokens(text)
        features = words + [f"{a}_{b}" for a, b in itertools.pairwise(words)]
        counts: dict[int, float] = {}
        for feature in features:
            digest = hashlib.sha256(feature.encode("utf-8")).digest()
            slot = int.from_bytes(digest[:4], "big") % self._dimension
            sign = 1.0 if digest[4] & 1 else -1.0
            weight = 0.5 if "_" in feature else 1.0
            counts[slot] = counts.get(slot, 0.0) + sign * weight
        vector = [0.0] * self._dimension
        for slot, value in counts.items():
            vector[slot] = (
                math.copysign(1.0 + math.log(abs(value)), value) if value else 0.0
            )
        norm = math.sqrt(sum(v * v for v in vector))
        if norm == 0.0:
            return tuple(vector)
        return tuple(v / norm for v in vector)


class InMemoryKnowledgeIndex:
    """Tenant-partitioned in-process index with filter-before-rank search."""

    def __init__(self, similarity: Similarity = cosine) -> None:
        """Create an empty index.

        Args:
            similarity: Scoring function; injectable so tests can observe
                exactly which chunks were ever scored.
        """
        self._similarity = similarity
        self._chunks: dict[str, dict[str, list[tuple[KnowledgeChunk, Vector]]]] = {}
        self._lock = Lock()

    def replace_document(
        self,
        tenant_id: str,
        source_uri: str,
        chunks: Sequence[tuple[KnowledgeChunk, Vector]],
    ) -> bool:
        """Install one strictly newer document under the same lock as the comparison."""
        replacement = list(chunks)
        if not replacement:
            raise ValueError("A replacement document must have chunks")
        first = replacement[0][0]
        if any(
            chunk.tenant_id != tenant_id
            or chunk.source_uri != source_uri
            or chunk.document_version != first.document_version
            or chunk.content_hash != first.content_hash
            or chunk.access_label != first.access_label
            for chunk, _ in replacement
        ):
            raise ValueError("Chunk does not belong to the document being replaced")
        with self._lock:
            documents = self._chunks.setdefault(tenant_id, {})
            current = documents.get(source_uri)
            if (
                current is not None
                and current[0][0].document_version >= first.document_version
            ):
                return False
            documents[source_uri] = replacement
            return True

    def search(
        self,
        tenant_id: str,
        access_labels: frozenset[str],
        vector: Vector,
        limit: int,
    ) -> Sequence[ScoredChunk]:
        """Return the top ``limit`` permitted chunks of one tenant.

        Only chunks of ``tenant_id`` whose access label is in
        ``access_labels`` become candidates; nothing else is ever scored.
        """
        with self._lock:
            candidates = [
                (chunk, chunk_vector)
                for document in self._chunks.get(tenant_id, {}).values()
                for chunk, chunk_vector in document
                if chunk.tenant_id == tenant_id and chunk.access_label in access_labels
            ]
        scored = [
            ScoredChunk(chunk, self._similarity(vector, chunk_vector))
            for chunk, chunk_vector in candidates
        ]
        scored.sort(key=lambda item: (-item.score, item.chunk.chunk_id))
        return scored[:limit]

    def get(self, tenant_id: str, chunk_id: str) -> KnowledgeChunk | None:
        """Resolve a chunk ID within one tenant only."""
        with self._lock:
            for document in self._chunks.get(tenant_id, {}).values():
                for chunk, _ in document:
                    if chunk.chunk_id == chunk_id:
                        return chunk
        return None

    def chunk_ids(self, tenant_id: str) -> list[str]:
        """Return one tenant's chunk IDs (read-only diagnostic for reviewers)."""
        with self._lock:
            return sorted(
                chunk.chunk_id
                for document in self._chunks.get(tenant_id, {}).values()
                for chunk, _ in document
            )

    def documents(self, tenant_id: str) -> Sequence[tuple[str, int]]:
        """Return the tenant's indexed documents and versions, sorted."""
        with self._lock:
            return sorted(
                (uri, chunks[0][0].document_version)
                for uri, chunks in self._chunks.get(tenant_id, {}).items()
                if chunks
            )
