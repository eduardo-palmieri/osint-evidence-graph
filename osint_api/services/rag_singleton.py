from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

_QDRANT_STORE = "qdrant_storage"


@lru_cache(maxsize=1)
def get_rag_service():
    """
    Returns RAGServiceV2 (Qdrant + BM25 + reranker) when the Qdrant store
    exists, otherwise falls back to NativeRAGService (Jaccard JSONL).

    The fallback ensures the API starts cleanly before the first
    `python -m rag.pipeline --ingest` run.
    """
    if Path(_QDRANT_STORE).exists():
        try:
            from rag.pipeline import RAGServiceV2
            logger.info("Using RAGServiceV2 (Qdrant + hybrid retrieval)")
            return RAGServiceV2(storage_path=_QDRANT_STORE)
        except Exception as exc:
            logger.warning("RAGServiceV2 init failed (%s) — falling back to NativeRAGService", exc)

    from osint_api.services.rag_service_native import NativeRAGService
    logger.info("Using NativeRAGService (Jaccard JSONL fallback)")
    return NativeRAGService()
