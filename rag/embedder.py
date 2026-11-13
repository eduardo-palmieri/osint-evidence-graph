"""
Sentence-transformer embedding service.

Model: BAAI/bge-base-en-v1.5
  - 768-dim embeddings, ~435 MB
  - Runs on CPU to leave VRAM for the generative model
  - First call triggers a one-time model download (~435 MB)

BGE models expect a query prefix for asymmetric retrieval:
  - Documents: indexed as-is
  - Queries:   prefixed with "Represent this sentence for searching relevant passages: "
"""
from __future__ import annotations

import threading
from typing import Any

import torch
from sentence_transformers import SentenceTransformer

_MODEL_NAME = "BAAI/bge-base-en-v1.5"
_QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
_BATCH_SIZE = 64
_EMBEDDING_DIM = 768


class Embedder:
    """Lazy-loading singleton-compatible embedding service."""

    def __init__(self, model_name: str = _MODEL_NAME, device: str = "cpu") -> None:
        self._model_name = model_name
        self._device = device
        self._model: SentenceTransformer | None = None
        self._lock = threading.Lock()

    def _load(self) -> None:
        with self._lock:
            if self._model is not None:
                return
            self._model = SentenceTransformer(self._model_name, device=self._device)
            self._model.eval()

    @property
    def dim(self) -> int:
        return _EMBEDDING_DIM

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """
        Embed a list of document texts. No prefix applied.
        Returns list of float lists (one per input text).
        """
        self._load()
        assert self._model is not None
        if not texts:
            return []
        with torch.no_grad():
            vecs = self._model.encode(
                texts,
                batch_size=_BATCH_SIZE,
                normalize_embeddings=True,
                show_progress_bar=False,
            )
        return vecs.tolist()

    def embed_query(self, query: str) -> list[float]:
        """
        Embed a single retrieval query with the BGE asymmetric prefix.
        """
        self._load()
        assert self._model is not None
        prefixed = _QUERY_PREFIX + query
        with torch.no_grad():
            vec = self._model.encode(
                [prefixed],
                normalize_embeddings=True,
                show_progress_bar=False,
            )
        return vec[0].tolist()

    def embed_queries(self, queries: list[str]) -> list[list[float]]:
        self._load()
        assert self._model is not None
        prefixed = [_QUERY_PREFIX + q for q in queries]
        with torch.no_grad():
            vecs = self._model.encode(
                prefixed,
                batch_size=_BATCH_SIZE,
                normalize_embeddings=True,
                show_progress_bar=False,
            )
        return vecs.tolist()


# Module-level singleton — shared across the application
_embedder: Embedder | None = None
_embedder_lock = threading.Lock()


def get_embedder(model_name: str = _MODEL_NAME, device: str = "cpu") -> Embedder:
    global _embedder
    with _embedder_lock:
        if _embedder is None:
            _embedder = Embedder(model_name=model_name, device=device)
    return _embedder
