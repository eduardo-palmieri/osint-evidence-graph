"""
End-to-end RAG pipeline and RAGServiceV2.

RAGServiceV2 is a drop-in upgrade for NativeRAGService with the same
ingest/query interface, backed by Qdrant + BM25 + cross-encoder reranking.

Usage (CLI ingestion):
  python -m rag.pipeline --ingest --jsonl data_processed/all.jsonl
  python -m rag.pipeline --ingest --jsonl data_processed/all.jsonl --domain cybersecurity

Usage (query):
  python -m rag.pipeline --query "CVE-2023-44487 HTTP/2 vulnerability" --top-k 5
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

from rag.bm25_index import BM25Index
from rag.chunker import Chunk, chunk_alpaca_record, chunk_document
from rag.embedder import Embedder, get_embedder
from rag.reranker import Reranker, get_reranker
from rag.retriever import HybridRetriever
from rag.vector_store import OSINTVectorStore

logger = logging.getLogger(__name__)

_DEFAULT_STORE_PATH = "qdrant_storage"


class RAGServiceV2:
    """
    Production RAG service wrapping the full hybrid pipeline.

    Interface is backwards-compatible with NativeRAGService so it can
    replace it in rag_singleton.py without changing any route code.
    """

    def __init__(
        self,
        storage_path: str = _DEFAULT_STORE_PATH,
        embedder: Embedder | None = None,
        reranker: Reranker | None = None,
    ) -> None:
        self._storage_path = storage_path
        self._embedder = embedder or get_embedder()
        self._reranker = reranker or get_reranker()
        self._lock = threading.Lock()
        self._initialized = False
        self._vector_store: OSINTVectorStore | None = None
        self._bm25: BM25Index | None = None
        self._retriever: HybridRetriever | None = None

    @property
    def _bm25_cache_path(self) -> str:
        return str(Path(self._storage_path) / "bm25_index.pkl")

    def _init(self) -> None:
        with self._lock:
            if self._initialized:
                return
            self._vector_store = OSINTVectorStore(
                storage_path=self._storage_path,
                embedder=self._embedder,
            )
            self._bm25 = BM25Index()

            # Try loading persisted BM25 first — much faster than scrolling Qdrant
            if not self._bm25.load(self._bm25_cache_path):
                # Fallback: bootstrap from Qdrant (first run or corrupt cache)
                existing = self._vector_store.get_all_contents()
                if existing:
                    self._bm25.add_documents(existing)
                    self._bm25.save(self._bm25_cache_path)
                    logger.info("BM25 bootstrapped from %d existing Qdrant documents", len(existing))

            self._retriever = HybridRetriever(
                self._vector_store,
                self._bm25,
                reranker=self._reranker,
            )
            self._initialized = True

    # ── Ingest interface (mirrors NativeRAGService) ────────────────────────────

    def ingest_document(
        self,
        content: str,
        source: str = "manual",
        title: str | None = None,
        doc_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Chunk, embed, and index a raw document string."""
        self._init()
        if self._vector_store is None or self._bm25 is None:
            raise RuntimeError("RAG service did not initialise correctly. Check logs.")

        meta = {
            "source": source,
            "title": title or "",
            **(metadata or {}),
        }
        chunks = chunk_document(content, meta)
        if not chunks:
            raise ValueError("Content produced no chunks after splitting")

        texts = [c.content for c in chunks]
        metas = [
            {**c.metadata, "chunk_index": c.chunk_index, "total_chunks": c.total_chunks}
            for c in chunks
        ]

        ids = self._vector_store.upsert_batch(texts, metas)
        new_docs = [{"id": pid, "content": t, "metadata": m} for pid, t, m in zip(ids, texts, metas)]
        self._bm25.add_documents(new_docs)
        self._bm25.save(self._bm25_cache_path)

        return {"doc_id": doc_id or ids[0], "chunks_ingested": len(chunks)}

    def ingest_tool_results(
        self, target: str, objective: str, tool_results: list[Any]
    ) -> int:
        """Convert tool results into indexed knowledge. Returns count of new chunks."""
        self._init()
        added = 0
        for tr in tool_results:
            source = getattr(tr, "source", "unknown")
            for hit in getattr(tr, "hits", []) or []:
                entity = getattr(hit, "entity", "") or ""
                summary = getattr(hit, "summary", "") or ""
                confidence = getattr(hit, "confidence", 0.5)
                source_url = getattr(hit, "source_url", None)
                title = getattr(hit, "title", None)

                content = "\n".join(filter(None, [
                    f"Target: {target}",
                    f"Objective: {objective}",
                    f"Source: {source}",
                    f"Entity: {entity}",
                    f"Summary: {summary}",
                    f"URL: {source_url}" if source_url else None,
                ])).strip()

                if not content:
                    continue

                try:
                    self.ingest_document(
                        content,
                        source=source,
                        title=title or entity or source,
                        metadata={
                            "target": target,
                            "entity": entity,
                            "confidence": float(confidence),
                            "source_url": source_url,
                            "kind": "tool_result",
                        },
                    )
                    added += 1
                except Exception as exc:
                    logger.warning("Failed to ingest tool result: %s", exc)

        return added

    def ingest_jsonl(
        self,
        jsonl_path: str,
        batch_size: int = 128,
        domain_filter: str | None = None,
    ) -> int:
        """
        Ingest a Phase 1 JSONL file in batches.
        Returns total chunks indexed.
        """
        self._init()
        # Use `is not None` — BM25Index.__len__ returns 0 on an empty index,
        # which would make `assert bm25` fail even when the object exists.
        if self._vector_store is None or self._bm25 is None:
            raise RuntimeError("RAG service did not initialise correctly. Check logs.")

        path = Path(jsonl_path)
        if not path.exists():
            raise FileNotFoundError(f"JSONL not found: {jsonl_path}")

        records: list[dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rec = json.loads(line)
                        if domain_filter and rec.get("domain") != domain_filter:
                            continue
                        records.append(rec)
                    except json.JSONDecodeError:
                        pass

        logger.info("Ingesting %d records from %s", len(records), jsonl_path)

        all_chunks: list[Chunk] = []
        for rec in records:
            all_chunks.extend(chunk_alpaca_record(rec))

        if not all_chunks:
            logger.warning("No chunks produced from %s", jsonl_path)
            return 0

        texts = [c.content for c in all_chunks]
        metas = [
            {**c.metadata, "chunk_index": c.chunk_index, "total_chunks": c.total_chunks}
            for c in all_chunks
        ]

        ids = self._vector_store.upsert_batch(texts, metas, batch_size=batch_size)
        new_docs = [{"id": pid, "content": t, "metadata": m} for pid, t, m in zip(ids, texts, metas)]
        self._bm25.add_documents(new_docs)
        self._bm25.save(self._bm25_cache_path)

        logger.info("Indexed %d chunks from %s", len(all_chunks), jsonl_path)
        return len(all_chunks)

    # ── Query interface (mirrors NativeRAGService) ─────────────────────────────

    def query(
        self,
        query: str,
        top_k: int = 5,
        domain: str | None = None,
        source: str | None = None,
        min_confidence: float | None = None,
        use_reranker: bool = True,
    ) -> list[dict[str, Any]]:
        """
        Hybrid retrieval + reranking.
        Returns list of {doc_id, content, metadata, score} dicts.
        Compatible with NativeRAGService.query() return format.
        """
        self._init()
        if self._retriever is None:
            raise RuntimeError("RAG service did not initialise correctly. Check logs.")

        results = self._retriever.retrieve(
            query,
            top_k=top_k,
            domain=domain,
            source=source,
            min_confidence=min_confidence,
            use_reranker=use_reranker,
        )

        return [
            {
                "doc_id": r["id"],
                "content": r["content"],
                "metadata": r.get("metadata", {}),
                "score": r.get("rerank_score", r.get("rrf_score", 0.0)),
            }
            for r in results
        ]

    def document_count(self) -> int:
        self._init()
        assert self._vector_store
        return self._vector_store.count()

    def close(self) -> None:
        if self._vector_store is not None:
            self._vector_store.close()


# ── Module-level singleton ────────────────────────────────────────────────────

_rag_v2: RAGServiceV2 | None = None
_rag_v2_lock = threading.Lock()


def get_rag_service_v2(storage_path: str = _DEFAULT_STORE_PATH) -> RAGServiceV2:
    global _rag_v2
    with _rag_v2_lock:
        if _rag_v2 is None:
            _rag_v2 = RAGServiceV2(storage_path=storage_path)
    return _rag_v2


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    import sys

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s — %(message)s")

    parser = argparse.ArgumentParser(description="OSINT RAG pipeline")
    parser.add_argument("--store-path", default=_DEFAULT_STORE_PATH)
    parser.add_argument("--ingest", action="store_true", help="Ingest JSONL file into Qdrant")
    parser.add_argument("--jsonl", default="data_processed/all.jsonl")
    parser.add_argument("--domain", default=None, help="Filter by domain during ingest")
    parser.add_argument("--query", default=None, help="Run a retrieval query")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--no-reranker", action="store_true")
    args = parser.parse_args()

    svc = get_rag_service_v2(storage_path=args.store_path)

    if args.ingest:
        if not Path(args.jsonl).exists():
            print(f"JSONL not found: {args.jsonl}")
            print("Run the data pipeline first: python -m data_pipeline.pipeline")
            sys.exit(1)
        n = svc.ingest_jsonl(args.jsonl, domain_filter=args.domain)
        print(f"[OK] Indexed {n} chunks -- total in store: {svc.document_count()}")

    if args.query:
        results = svc.query(args.query, top_k=args.top_k, use_reranker=not args.no_reranker)
        print(f"\nQuery: {args.query!r}\nTop-{args.top_k} results:\n")
        for i, r in enumerate(results, 1):
            meta = r.get("metadata", {})
            score = r.get("score", 0)
            print(f"[{i}] score={score:.4f}  source={meta.get('source','?')}  domain={meta.get('domain','?')}")
            print(f"    {r['content'][:200]}")
            print()

    if not args.ingest and not args.query:
        parser.print_help()
