"""
Retrieval evaluation harness.

Metrics:
  Precision@k  — fraction of top-k results that are relevant
  Recall@k     — fraction of relevant docs retrieved in top-k
  MRR          — Mean Reciprocal Rank (position of first relevant hit)
  NDCG@k       — Normalized Discounted Cumulative Gain (rank-weighted relevance)
  Hit@k        — binary: did any relevant doc appear in top-k?

Evaluation datasets are built from Phase 1 JSONL: we construct
(query, relevant_doc_ids) pairs by treating the instruction as the query
and the corresponding output chunk as the relevant document.

Usage:
  python -m rag.evaluation --store-path qdrant_storage
  python -m rag.evaluation --store-path qdrant_storage --n-queries 200
"""
from __future__ import annotations

import argparse
import json
import logging
import math
import random
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# ── metric functions ──────────────────────────────────────────────────────────

def precision_at_k(retrieved_ids: list[str], relevant_ids: set[str], k: int) -> float:
    top_k = retrieved_ids[:k]
    hits = sum(1 for rid in top_k if rid in relevant_ids)
    return hits / k if k > 0 else 0.0


def recall_at_k(retrieved_ids: list[str], relevant_ids: set[str], k: int) -> float:
    top_k = retrieved_ids[:k]
    hits = sum(1 for rid in top_k if rid in relevant_ids)
    return hits / len(relevant_ids) if relevant_ids else 0.0


def reciprocal_rank(retrieved_ids: list[str], relevant_ids: set[str]) -> float:
    for rank, rid in enumerate(retrieved_ids, start=1):
        if rid in relevant_ids:
            return 1.0 / rank
    return 0.0


def ndcg_at_k(retrieved_ids: list[str], relevant_ids: set[str], k: int) -> float:
    def dcg(ids: list[str]) -> float:
        return sum(
            (1.0 if rid in relevant_ids else 0.0) / math.log2(rank + 2)
            for rank, rid in enumerate(ids[:k])
        )

    actual = dcg(retrieved_ids)
    ideal_ids = [rid for rid in retrieved_ids if rid in relevant_ids] + \
                [rid for rid in retrieved_ids if rid not in relevant_ids]
    ideal = dcg(ideal_ids)
    return actual / ideal if ideal > 0 else 0.0


def hit_at_k(retrieved_ids: list[str], relevant_ids: set[str], k: int) -> float:
    return 1.0 if any(rid in relevant_ids for rid in retrieved_ids[:k]) else 0.0


def compute_metrics(
    retrieved_ids: list[str],
    relevant_ids: set[str],
    k: int = 5,
) -> dict[str, float]:
    return {
        f"precision@{k}": precision_at_k(retrieved_ids, relevant_ids, k),
        f"recall@{k}": recall_at_k(retrieved_ids, relevant_ids, k),
        "mrr": reciprocal_rank(retrieved_ids, relevant_ids),
        f"ndcg@{k}": ndcg_at_k(retrieved_ids, relevant_ids, k),
        f"hit@{k}": hit_at_k(retrieved_ids, relevant_ids, k),
    }


# ── evaluation dataset builder ────────────────────────────────────────────────

def build_eval_pairs(
    jsonl_path: str,
    n_queries: int = 100,
    seed: int = 42,
) -> list[dict[str, Any]]:
    """
    Build (query, relevant_content) pairs from Phase 1 JSONL.
    Strategy: instruction → query, output → relevant document.
    """
    rng = random.Random(seed)
    records: list[dict[str, Any]] = []

    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    sampled = rng.sample(records, min(n_queries, len(records)))
    return [
        {
            "query": rec.get("instruction", ""),
            "relevant_content": rec.get("output", ""),
            "source": rec.get("source", ""),
            "domain": rec.get("domain", ""),
        }
        for rec in sampled
        if rec.get("instruction") and rec.get("output")
    ]


# ── main eval loop ────────────────────────────────────────────────────────────

def run_evaluation(
    retriever: Any,          # HybridRetriever
    eval_pairs: list[dict[str, Any]],
    k: int = 5,
    use_reranker: bool = True,
) -> dict[str, float]:
    """
    Run retrieval evaluation over all (query, relevant_content) pairs.
    Relevant document is matched by exact content substring.
    """
    all_metrics: list[dict[str, float]] = []

    for pair in eval_pairs:
        query = pair["query"]
        relevant_content = pair["relevant_content"]

        results = retriever.retrieve(
            query,
            top_k=k,
            domain=pair.get("domain") or None,
            use_reranker=use_reranker,
        )

        retrieved_ids = [r["id"] for r in results]

        # Mark a result as relevant if its content overlaps with the reference output.
        # (Exact ID matching is unreliable across re-ingests; content overlap is more robust.)
        relevant_ids: set[str] = set()
        relevant_snippet = relevant_content[:200].lower()
        for r in results:
            if relevant_snippet and relevant_snippet[:50] in r["content"].lower():
                relevant_ids.add(r["id"])

        metrics = compute_metrics(retrieved_ids, relevant_ids, k=k)
        all_metrics.append(metrics)

    if not all_metrics:
        return {}

    avg = {
        metric: sum(m[metric] for m in all_metrics) / len(all_metrics)
        for metric in all_metrics[0]
    }
    return avg


def print_eval_report(metrics: dict[str, float], k: int = 5) -> None:
    print(f"\n{'='*55}")
    print("RAG RETRIEVAL EVALUATION")
    print(f"{'='*55}")
    for name, value in sorted(metrics.items()):
        bar = "█" * int(value * 30) + "░" * (30 - int(value * 30))
        print(f"  {name:<15} {value:.4f}  |{bar}|")

    # Evaluation gates from the RAG architect skill
    gates = {
        f"precision@{k}": 0.40,
        f"recall@{k}": 0.30,
        "mrr": 0.35,
        f"hit@{k}": 0.55,
    }
    print()
    all_passed = True
    for metric, threshold in gates.items():
        val = metrics.get(metric, 0.0)
        status = "✅" if val >= threshold else "⚠ "
        if val < threshold:
            all_passed = False
        print(f"  {status} {metric:<15} {val:.4f} (threshold: {threshold:.2f})")

    print(f"\n  {'✅ All gates passed.' if all_passed else '⚠  Some gates failed — check chunking & embedding quality.'}")
    print(f"{'='*55}\n")


if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(levelname)s — %(message)s")

    parser = argparse.ArgumentParser(description="RAG retrieval evaluation")
    parser.add_argument("--store-path", default="qdrant_storage")
    parser.add_argument("--val-jsonl", default="data_processed/val.jsonl")
    parser.add_argument("--n-queries", type=int, default=100)
    parser.add_argument("--k", type=int, default=5)
    parser.add_argument("--no-reranker", action="store_true")
    args = parser.parse_args()

    if not Path(args.val_jsonl).exists():
        print(f"Val JSONL not found: {args.val_jsonl}")
        print("Run the data pipeline first: python -m data_pipeline.pipeline")
        sys.exit(1)

    if not Path(args.store_path).exists():
        print(f"Qdrant store not found: {args.store_path}")
        print("Run the RAG pipeline first: python -m rag.pipeline --ingest")
        sys.exit(1)

    from rag.bm25_index import BM25Index
    from rag.retriever import HybridRetriever
    from rag.vector_store import OSINTVectorStore

    vs = OSINTVectorStore(storage_path=args.store_path)
    bm25 = BM25Index()
    all_docs = vs.get_all_contents(limit=100_000)
    bm25.add_documents(all_docs)

    retriever = HybridRetriever(vs, bm25)

    pairs = build_eval_pairs(args.val_jsonl, n_queries=args.n_queries)
    print(f"Running evaluation on {len(pairs)} query pairs...")

    metrics = run_evaluation(retriever, pairs, k=args.k, use_reranker=not args.no_reranker)
    print_eval_report(metrics, k=args.k)
