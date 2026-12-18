"""
Semantic Claim Normaliser  —  Phase 3
=======================================
Resolves the structural bottleneck identified by Phase 2:

  Phase 2 finding: 97% of claims are UNRESOLVED because two sources reporting
  the same fact in different words produce two separate ClaimNodes instead of
  one SUPPORTED ClaimNode.

  "Born in Pretoria in 1971"          ← source A
  "Musk was born in Pretoria, 1971"   ← source B
  → Should be ONE ClaimNode with two supporting sources (status: SUPPORTED)
  → Was TWO ClaimNodes, each UNRESOLVED

Solution:
  Within each (entity, claim_type) group, compute pairwise cosine similarity
  of sentence embeddings (BAAI/bge-base-en-v1.5, already loaded for RAG).
  Claims with similarity ≥ τ are merged: one canonical ClaimNode absorbs the
  supporting_sources of all its near-duplicates.

Similarity threshold τ = 0.82
  - Chosen empirically: high enough to avoid merging distinct facts
    (e.g. "CEO of Tesla" ≠ "CEO of SpaceX"), low enough to merge paraphrases.
  - Conservative: a false merge (two different facts treated as one) is worse
    than a missed merge (two identical facts staying separate).
  - τ can be overridden at construction time for ablation experiments.

Algorithm  (Union-Find over similarity graph)
  1. Embed all claim texts in a group as documents (no query prefix).
  2. Build a similarity matrix via vectorised dot product (O(n²) per group,
     groups are small so this is fast).
  3. Run Union-Find: if sim(i, j) ≥ τ and the compatibility guard holds
     (same material values and same polarity, see claim_values.py), merge i
     and j into the same cluster. compat_guard=False merges on similarity only.
  4. Each cluster → one canonical ClaimNode (the longest text wins as the
     representative, heuristically the most informative).
  5. Redirect all supporting/contradicting source lists to the canonical node.
  6. Delete the duplicate nodes.

Performance
  - Embedder loads once (shared with RAG pipeline).
  - For a typical investigation (100-200 claims across 20-30 entity+type groups),
    the total embedding cost is ~0.5s on CPU.
  - Disabled automatically when the embedder is unavailable (graceful fallback).
"""
from __future__ import annotations

import logging
from collections import defaultdict
from typing import TYPE_CHECKING

import numpy as np

from osint_api.services.claim_values import extract_values, has_negation

if TYPE_CHECKING:
    from osint_api.services.evidence_graph import ClaimNode, EvidenceStateGraph

logger = logging.getLogger(__name__)

# Default similarity threshold — conservative to avoid false merges
DEFAULT_TAU: float = 0.82


# ── Union-Find ────────────────────────────────────────────────────────────────

class _UnionFind:
    def __init__(self, n: int) -> None:
        self._parent = list(range(n))
        self._rank = [0] * n

    def find(self, x: int) -> int:
        while self._parent[x] != x:
            self._parent[x] = self._parent[self._parent[x]]
            x = self._parent[x]
        return x

    def union(self, x: int, y: int) -> None:
        rx, ry = self.find(x), self.find(y)
        if rx == ry:
            return
        if self._rank[rx] < self._rank[ry]:
            rx, ry = ry, rx
        self._parent[ry] = rx
        if self._rank[rx] == self._rank[ry]:
            self._rank[rx] += 1

    def clusters(self, n: int) -> dict[int, list[int]]:
        groups: dict[int, list[int]] = defaultdict(list)
        for i in range(n):
            groups[self.find(i)].append(i)
        return dict(groups)


# ── Normaliser ────────────────────────────────────────────────────────────────

class ClaimNormaliser:
    """
    Merge semantically equivalent ClaimNodes within an EvidenceStateGraph.

    Parameters
    ----------
    tau : float
        Cosine similarity threshold for merging (default 0.82).
    min_group_size : int
        Skip groups with fewer than this many claims (embedding overhead
        not worth it for singletons). Default 2.
    compat_guard : bool
        Paper Algorithm 1: merge a similar pair only if both texts state the
        same material values and the same polarity. False reproduces the
        similarity-only merging used in the reported batch runs.
    """

    def __init__(
        self,
        tau: float = DEFAULT_TAU,
        min_group_size: int = 2,
        compat_guard: bool = True,
    ) -> None:
        self.tau = tau
        self.min_group_size = min_group_size
        self.compat_guard = compat_guard
        self._embedder = None

    def _get_embedder(self):
        if self._embedder is None:
            try:
                from rag.embedder import get_embedder
                self._embedder = get_embedder()
            except Exception as exc:
                logger.warning("Embedder unavailable — claim normalisation disabled: %s", exc)
                self._embedder = False   # sentinel: tried and failed
        return self._embedder if self._embedder is not False else None

    def normalise(self, graph: "EvidenceStateGraph") -> dict[str, int]:
        """
        Merge duplicate claims in-place.

        Returns
        -------
        stats : dict with keys merged_total, groups_processed, groups_with_merges
        """
        embedder = self._get_embedder()
        if embedder is None:
            logger.info("Claim normalisation skipped (embedder unavailable).")
            return {"merged_total": 0, "groups_processed": 0, "groups_with_merges": 0, "guard_blocked": 0}

        # Group claim_ids by (entity_lower, claim_type)
        groups: dict[tuple[str, str], list[str]] = defaultdict(list)
        for cid, claim in graph.claims.items():
            groups[(claim.entity.lower(), claim.claim_type)].append(cid)

        stats = {"merged_total": 0, "groups_processed": 0, "groups_with_merges": 0, "guard_blocked": 0}

        for (entity, ctype), claim_ids in groups.items():
            if len(claim_ids) < self.min_group_size:
                continue

            claims = [graph.claims[cid] for cid in claim_ids]
            texts  = [c.claim_text for c in claims]
            n      = len(texts)

            stats["groups_processed"] += 1

            # Embed all texts in the group
            try:
                vecs = np.array(embedder.embed_documents(texts), dtype=np.float32)
            except Exception as exc:
                logger.warning("Embedding failed for group (%s, %s): %s", entity, ctype, exc)
                continue

            # Pairwise cosine similarity (vectors already unit-normalised)
            sim_matrix = vecs @ vecs.T   # shape (n, n)

            # Union-Find clustering, with the compatibility guard of Algorithm 1:
            # equal material values V(x) and equal polarity nu(x)
            signatures = (
                [(extract_values(t), has_negation(t)) for t in texts]
                if self.compat_guard else None
            )
            uf = _UnionFind(n)
            for i in range(n):
                for j in range(i + 1, n):
                    if float(sim_matrix[i, j]) >= self.tau:
                        if signatures is not None and signatures[i] != signatures[j]:
                            stats["guard_blocked"] += 1
                            continue
                        uf.union(i, j)

            clusters = uf.clusters(n)
            group_merges = 0

            for root, members in clusters.items():
                if len(members) < 2:
                    continue

                # Canonical node = the one with the longest claim_text
                # (heuristic: longer = more informative)
                canonical_idx = max(members, key=lambda i: len(texts[i]))
                canonical_id  = claim_ids[canonical_idx]
                canonical     = graph.claims[canonical_id]

                for idx in members:
                    if idx == canonical_idx:
                        continue
                    dup_id  = claim_ids[idx]
                    dup     = graph.claims[dup_id]

                    # Merge sources into canonical
                    for sid in dup.supporting_sources:
                        if sid not in canonical.supporting_sources:
                            canonical.supporting_sources.append(sid)

                    for sid in dup.contradicting_sources:
                        if sid not in canonical.contradicting_sources:
                            canonical.contradicting_sources.append(sid)

                    # Keep the source spans of every merged member
                    for span in dup.source_span:
                        if span not in canonical.source_span:
                            canonical.source_span.append(span)

                    # Redirect graph edges from dup → canonical
                    for i, (src, tgt, etype, meta) in enumerate(graph._edges):
                        if tgt == dup_id:
                            graph._edges[i] = (src, canonical_id, etype, meta)
                        if src == dup_id:
                            graph._edges[i] = (canonical_id, tgt, etype, meta)

                    # Remove duplicate node
                    del graph.claims[dup_id]
                    group_merges += 1
                    stats["merged_total"] += 1

                if group_merges > 0:
                    stats["groups_with_merges"] += 1

        logger.info(
            "Claim normalisation: merged %d duplicates across %d groups (%d groups had merges)",
            stats["merged_total"], stats["groups_processed"], stats["groups_with_merges"],
        )
        return stats


# ── Module-level singleton ────────────────────────────────────────────────────

_normaliser: ClaimNormaliser | None = None


def get_normaliser(tau: float = DEFAULT_TAU, compat_guard: bool = True) -> ClaimNormaliser:
    global _normaliser
    if _normaliser is None or _normaliser.tau != tau or _normaliser.compat_guard != compat_guard:
        _normaliser = ClaimNormaliser(tau=tau, compat_guard=compat_guard)
    return _normaliser
