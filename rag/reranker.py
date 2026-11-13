"""
Cross-encoder reranker for final top-k selection.

Model: cross-encoder/ms-marco-MiniLM-L-6-v2
  - ~66 MB, runs on CPU
  - Scores (query, passage) pairs directly — much more accurate than bi-encoder
  - Applied after RRF fusion to the top-20 candidates

Reranking is the single highest-leverage improvement in a RAG pipeline.
It runs over only top-k candidates so latency stays bounded.
"""
from __future__ import annotations

import logging
import threading
from typing import Any

from sentence_transformers import CrossEncoder

logger = logging.getLogger(__name__)

_MODEL_NAME = "cross-encoder/ms-marco-MiniLM-L-6-v2"
_MAX_LENGTH = 512


class Reranker:
    def __init__(self, model_name: str = _MODEL_NAME, device: str = "cpu") -> None:
        self._model_name = model_name
        self._device = device
        self._model: CrossEncoder | None = None
        self._lock = threading.Lock()

    def _load(self) -> None:
        with self._lock:
            if self._model is not None:
                return
            self._model = CrossEncoder(
                self._model_name,
                device=self._device,
                max_length=_MAX_LENGTH,
            )
            logger.info("Reranker loaded: %s", self._model_name)

    def rerank(
        self,
        query: str,
        candidates: list[dict[str, Any]],
        top_n: int = 5,
    ) -> list[dict[str, Any]]:
        """
        Score and rerank candidate documents against a query.

        Args:
            query:      the user's search query
            candidates: list of {id, content, score, metadata} dicts from RRF
            top_n:      how many to return after reranking

        Returns:
            Top-n candidates in descending rerank score order,
            each with a 'rerank_score' field added.
        """
        if not candidates:
            return []

        self._load()
        assert self._model is not None

        pairs = [(query, c["content"][:_MAX_LENGTH]) for c in candidates]
        scores = self._model.predict(pairs, show_progress_bar=False)

        ranked = sorted(
            zip(candidates, scores.tolist()),
            key=lambda x: x[1],
            reverse=True,
        )

        return [
            {**cand, "rerank_score": float(score)}
            for cand, score in ranked[:top_n]
        ]


_reranker: Reranker | None = None
_reranker_lock = threading.Lock()


def get_reranker(model_name: str = _MODEL_NAME, device: str = "cpu") -> Reranker:
    global _reranker
    with _reranker_lock:
        if _reranker is None:
            _reranker = Reranker(model_name=model_name, device=device)
    return _reranker
