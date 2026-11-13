"""
Hybrid retriever combining dense vector search and BM25 sparse retrieval
via Reciprocal Rank Fusion (RRF), followed by cross-encoder reranking.

Retrieval flow:
  query
    ├── dense  (Qdrant cosine, top_dense candidates)
    ├── sparse (BM25 keyword, top_sparse candidates)
    │
    └── RRF fusion → merged ranked list (top_rrf)
          │
          └── cross-encoder reranker → final top_k

RRF formula:   score(d) = Σ 1 / (k + rank(d, list_i))
where k=60 (standard; dampens effect of high-rank outliers).

Design notes:
  - Dense search excels on semantic similarity and paraphrases
  - BM25 excels on exact identifiers (CVE-2023-1234, 8.8.8.8, sha256 hashes)
  - RRF is parameter-free and robust to score scale differences
  - Reranking on top-20 adds ~50ms but substantially improves precision
"""
from __future__ import annotations

import logging
from typing import Any

from rag.bm25_index import BM25Index
from rag.reranker import Reranker, get_reranker
from rag.vector_store import OSINTVectorStore

logger = logging.getLogger(__name__)

_RRF_K = 60          # standard RRF constant
_TOP_DENSE = 20      # candidates from vector search
_TOP_SPARSE = 20     # candidates from BM25
_TOP_RRF = 20        # candidates passed to reranker
_DEFAULT_TOP_K = 5   # final results after reranking


def _rrf_score(rank: int, k: int = _RRF_K) -> float:
    return 1.0 / (k + rank + 1)


def _reciprocal_rank_fusion(
    dense_results: list[dict[str, Any]],
    sparse_results: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Merge two ranked lists using RRF. Returns a deduplicated list sorted
    by descending RRF score, preserving the richer metadata from either list.
    """
    scores: dict[str, float] = {}
    docs: dict[str, dict[str, Any]] = {}

    for rank, hit in enumerate(dense_results):
        doc_id = hit["id"]
        scores[doc_id] = scores.get(doc_id, 0.0) + _rrf_score(rank)
        docs[doc_id] = hit

    for rank, hit in enumerate(sparse_results):
        doc_id = hit["id"]
        scores[doc_id] = scores.get(doc_id, 0.0) + _rrf_score(rank)
        if doc_id not in docs:
            docs[doc_id] = hit

    merged = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    return [
        {**docs[doc_id], "rrf_score": rrf_score}
        for doc_id, rrf_score in merged
    ]


class HybridRetriever:
    def __init__(
        self,
        vector_store: OSINTVectorStore,
        bm25_index: BM25Index,
        reranker: Reranker | None = None,
        top_dense: int = _TOP_DENSE,
        top_sparse: int = _TOP_SPARSE,
        top_rrf: int = _TOP_RRF,
    ) -> None:
        self.vector_store = vector_store
        self.bm25_index = bm25_index
        self.reranker = reranker or get_reranker()
        self.top_dense = top_dense
        self.top_sparse = top_sparse
        self.top_rrf = top_rrf

    def retrieve(
        self,
        query: str,
        top_k: int = _DEFAULT_TOP_K,
        domain: str | None = None,
        source: str | None = None,
        min_confidence: float | None = None,
        use_reranker: bool = True,
    ) -> list[dict[str, Any]]:
        """
        Full hybrid retrieval pipeline: dense + sparse → RRF → rerank.

        Args:
            query:          natural language or keyword query
            top_k:          number of final results to return
            domain:         metadata filter (e.g. "cybersecurity")
            source:         metadata filter (e.g. "mitre_attck")
            min_confidence: minimum confidence score filter (0.0–1.0)
            use_reranker:   set False to skip reranking (faster, lower quality)

        Returns:
            List of result dicts with {id, content, metadata, rrf_score,
            rerank_score (if reranked), dense_score, ...}
        """
        if not query.strip():
            return []

        # 1. Dense retrieval
        dense = self.vector_store.search(
            query,
            top_k=self.top_dense,
            domain=domain,
            source=source,
            min_confidence=min_confidence,
        )
        for hit in dense:
            hit["dense_score"] = hit.pop("score", 0.0)

        # 2. Sparse retrieval (BM25 doesn't support metadata filtering —
        #    post-filter by domain/source if provided)
        sparse = self.bm25_index.search(query, top_k=self.top_sparse)
        if domain:
            sparse = [h for h in sparse if h.get("metadata", {}).get("domain") == domain]
        if source:
            sparse = [h for h in sparse if h.get("metadata", {}).get("source") == source]
        for hit in sparse:
            hit["bm25_score"] = hit.pop("score", 0.0)

        if not dense and not sparse:
            logger.debug("Hybrid retrieval returned no candidates for query: %r", query[:80])
            return []

        # 3. RRF fusion
        fused = _reciprocal_rank_fusion(dense, sparse)[: self.top_rrf]

        # 4. Rerank
        if use_reranker and fused:
            results = self.reranker.rerank(query, fused, top_n=top_k)
        else:
            results = fused[:top_k]

        logger.debug(
            "Retrieval: dense=%d sparse=%d fused=%d final=%d",
            len(dense), len(sparse), len(fused), len(results),
        )
        return results
