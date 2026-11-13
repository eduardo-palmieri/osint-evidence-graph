"""
Qdrant vector store wrapper using local embedded storage (no Docker required).

Storage layout:
  qdrant_storage/   — Qdrant on-disk index

Collection schema per point:
  id       : deterministic UUID derived from content hash
  vector   : 768-dim bge-base float embedding
  payload  : {content, source, domain, confidence, date, entity_type, field, ...}

Metadata filtering supports:
  - domain       : "cybersecurity" | "financial_fraud" | "person_osint" | "geopolitical"
  - source       : tool name, collector name
  - confidence   : float 0–1 (qdrant range filter)
  - date_after   : ISO date string
"""
from __future__ import annotations

import hashlib
import logging
import threading
import uuid
from pathlib import Path
from typing import Any

from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    FieldCondition,
    Filter,
    MatchValue,
    PointStruct,
    Range,
    VectorParams,
)

from rag.embedder import Embedder, get_embedder

logger = logging.getLogger(__name__)

_COLLECTION = "osint_kb"
_EMBEDDING_DIM = 768


def _content_id(content: str) -> str:
    """Deterministic UUID from content SHA-256 — enables idempotent upsert."""
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return str(uuid.UUID(digest[:32]))


class OSINTVectorStore:
    def __init__(
        self,
        storage_path: str = "qdrant_storage",
        collection: str = _COLLECTION,
        embedder: Embedder | None = None,
    ) -> None:
        self._path = Path(storage_path)
        self._path.mkdir(parents=True, exist_ok=True)
        self._collection = collection
        self._embedder = embedder or get_embedder()
        self._lock = threading.Lock()
        self._client: QdrantClient | None = None

    def _get_client(self) -> QdrantClient:
        with self._lock:
            if self._client is None:
                self._client = QdrantClient(path=str(self._path))
                self._ensure_collection()
        return self._client

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                try:
                    self._client.close()
                except Exception:
                    pass
                self._client = None

    def _ensure_collection(self) -> None:
        assert self._client is not None
        existing = {c.name for c in self._client.get_collections().collections}
        if self._collection not in existing:
            self._client.create_collection(
                collection_name=self._collection,
                vectors_config=VectorParams(
                    size=_EMBEDDING_DIM,
                    distance=Distance.COSINE,
                ),
            )
            logger.info("Created Qdrant collection '%s'", self._collection)

    # ── ingestion ─────────────────────────────────────────────────────────────

    def upsert(self, content: str, metadata: dict[str, Any]) -> str:
        """
        Embed and upsert a single document. Returns the point ID.
        Idempotent: same content → same ID → overwrites previous version.
        """
        point_id = _content_id(content)
        vector = self._embedder.embed_documents([content])[0]
        payload = {"content": content, **metadata}

        client = self._get_client()
        client.upsert(
            collection_name=self._collection,
            points=[PointStruct(id=point_id, vector=vector, payload=payload)],
        )
        return point_id

    def upsert_batch(
        self, texts: list[str], metadatas: list[dict[str, Any]], batch_size: int = 64
    ) -> list[str]:
        """
        Batch upsert with chunked embedding to respect memory limits.
        Returns list of point IDs.
        """
        assert len(texts) == len(metadatas), "texts and metadatas must be the same length"
        if not texts:
            return []

        ids: list[str] = [_content_id(t) for t in texts]
        client = self._get_client()

        for start in range(0, len(texts), batch_size):
            batch_texts = texts[start : start + batch_size]
            batch_metas = metadatas[start : start + batch_size]
            batch_ids = ids[start : start + batch_size]

            vectors = self._embedder.embed_documents(batch_texts)
            points = [
                PointStruct(
                    id=pid,
                    vector=vec,
                    payload={"content": text, **meta},
                )
                for pid, vec, text, meta in zip(batch_ids, vectors, batch_texts, batch_metas)
            ]
            client.upsert(collection_name=self._collection, points=points)

        logger.debug("Upserted %d points to Qdrant", len(ids))
        return ids

    # ── search ────────────────────────────────────────────────────────────────

    def search(
        self,
        query: str,
        top_k: int = 20,
        domain: str | None = None,
        source: str | None = None,
        min_confidence: float | None = None,
    ) -> list[dict[str, Any]]:
        """
        Dense vector search with optional metadata filters.
        Returns list of {id, score, content, metadata} dicts.
        """
        query_vec = self._embedder.embed_query(query)

        conditions: list[Any] = []
        if domain:
            conditions.append(FieldCondition(key="domain", match=MatchValue(value=domain)))
        if source:
            conditions.append(FieldCondition(key="source", match=MatchValue(value=source)))
        if min_confidence is not None:
            conditions.append(
                FieldCondition(key="confidence", range=Range(gte=min_confidence))
            )

        qfilter = Filter(must=conditions) if conditions else None
        client = self._get_client()

        # qdrant-client >= 1.7 replaced .search() with .query_points()
        if hasattr(client, "query_points"):
            result = client.query_points(
                collection_name=self._collection,
                query=query_vec,
                query_filter=qfilter,
                limit=top_k,
                with_payload=True,
            )
            hits = result.points
        else:
            hits = client.search(
                collection_name=self._collection,
                query_vector=query_vec,
                query_filter=qfilter,
                limit=top_k,
                with_payload=True,
            )

        return [
            {
                "id": str(h.id),
                "score": h.score,
                "content": h.payload.get("content", ""),
                "metadata": {k: v for k, v in h.payload.items() if k != "content"},
            }
            for h in hits
        ]

    # ── utilities ─────────────────────────────────────────────────────────────

    def count(self) -> int:
        client = self._get_client()
        return client.count(collection_name=self._collection).count

    def get_all_contents(self, limit: int = 100_000) -> list[dict[str, Any]]:
        """Scroll through all points — used to rebuild BM25 index."""
        client = self._get_client()
        records, _offset = client.scroll(
            collection_name=self._collection,
            limit=limit,
            with_payload=True,
            with_vectors=False,
        )
        return [
            {
                "id": str(r.id),
                "content": r.payload.get("content", ""),
                "metadata": {k: v for k, v in r.payload.items() if k != "content"},
            }
            for r in records
        ]

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None
