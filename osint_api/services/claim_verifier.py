"""
Claim Verifier  —  Phase 5
============================
Links each DecomposedClaim (from the LLM narrative) back to the
Evidence State Graph and assigns a verification label (paper Section 4.7):

  SUPPORTED    – linked ESG claim is SUPPORTED
  CONTRADICTED – linked ESG claim is CONTRADICTED
  UNRESOLVED   – linked ESG claim is UNRESOLVED
  PARTIAL      – linked, but the ESG sentence states several facts, so its
                 status need not hold for the report claim; counted as unverified
  UNMATCHED    – no ESG claim reaches the matching threshold

Matching strategy
-----------------
1. Filter ESG claims by entity: equal, or one entity is a substring of the other.
2. Within that set, embed the decomposed claim_text and the ESG claim_text
   using BAAI/bge-base-en-v1.5; the best cosine similarity >= MATCH_TAU
   (default 0.70) links the claim.
3. Single-fact test: the linked ESG sentence is passed through the claim
   decomposer. One atomic claim means a single fact and the full status is
   transferred; several atomic claims give PARTIAL. The test costs one
   decomposer (LLM) call per distinct linked ESG claim.

Fallback (no embedder)
----------------------
Word overlap between the claim texts is used instead of cosine similarity.

Output
------
  - h = unmatched / total      (unmatched rate: report claims with no evidence in
                                the graph; not the same as false claims)
  - v = (S + 0.5 U) / total    (verification score; PARTIAL and CONTRADICTED
                                links contribute nothing)
"""
from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable

import numpy as np

from osint_api.services.claim_decomposer import DecomposedClaim, DecompositionResult
from osint_api.services.evidence_graph import EvidenceStateGraph, EvidenceStatus

logger = logging.getLogger(__name__)

MATCH_TAU: float = 0.70   # minimum cosine similarity to link a claim to an ESG node

LABEL_UNMATCHED = "Unmatched"
LABEL_PARTIAL = "Partial"

# text -> True (one fact), False (several facts), None (could not be determined)
SingleFactCheck = Callable[[str], "bool | None"]


def decomposer_single_fact(text: str) -> bool | None:
    """Single-fact test of paper Section 4.7, using the claim decomposer (LLM call)."""
    from osint_api.services.claim_decomposer import get_decomposer
    result = get_decomposer().decompose(text, "")
    if result.fallback_used:
        return None   # the LLM was unavailable: the sentence-split fallback is not a test
    return result.claim_count == 1


# ── Result model ──────────────────────────────────────────────────────────────

@dataclass
class VerificationResult:
    target: str
    claims: list[DecomposedClaim] = field(default_factory=list)
    supported: int = 0
    contradicted: int = 0
    unresolved: int = 0
    partial: int = 0
    unmatched: int = 0
    fallback_used: bool = False          # True if embedding unavailable → word-overlap match
    single_fact_checked: bool = True     # False if the single-fact test was disabled
    single_fact_unknown: int = 0         # links whose single-fact test could not be determined

    @property
    def total(self) -> int:
        return len(self.claims)

    @property
    def unmatched_rate(self) -> float:
        """h = m_X / m."""
        if self.total == 0:
            return 0.0
        return round(self.unmatched / self.total, 3)

    @property
    def hallucination_rate(self) -> float:
        """Alias of unmatched_rate, kept for existing API consumers."""
        return self.unmatched_rate

    @property
    def verification_score(self) -> float:
        """v = (m_S + 0.5 m_U) / m."""
        if self.total == 0:
            return 0.0
        score = (self.supported * 1.0 + self.unresolved * 0.5) / self.total
        return round(min(score, 1.0), 3)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "total_claims": self.total,
            "supported": self.supported,
            "contradicted": self.contradicted,
            "unresolved": self.unresolved,
            "partial": self.partial,
            "unmatched": self.unmatched,
            "unmatched_rate": self.unmatched_rate,
            "hallucination_rate": self.hallucination_rate,
            "verification_score": self.verification_score,
            "fallback_used": self.fallback_used,
            "single_fact_checked": self.single_fact_checked,
            "single_fact_unknown": self.single_fact_unknown,
            "claims": [
                {
                    "entity": c.entity,
                    "claim_type": c.claim_type,
                    "claim_text": c.claim_text,
                    "polarity": c.polarity,
                    "verification_status": c.verification_status,
                    "candidate_status": c.candidate_status,
                    "matched_claim_id": c.matched_claim_id,
                    "match_score": c.match_score,
                }
                for c in self.claims
            ],
        }


# ── Verifier ──────────────────────────────────────────────────────────────────

class ClaimVerifier:
    """
    Links DecomposedClaims to ESG nodes and assigns a verification label.

    Parameters
    ----------
    match_tau : float
        Minimum cosine similarity for a link (default 0.70).
    single_fact_check : bool
        Apply the single-fact test (paper Section 4.7). False transfers the full
        status of every link, as the verifier did before the test was added.
    single_fact_fn : callable, optional
        text -> True / False / None. Defaults to decomposer_single_fact (LLM call).
    """

    def __init__(
        self,
        match_tau: float = MATCH_TAU,
        single_fact_check: bool = True,
        single_fact_fn: SingleFactCheck | None = None,
    ) -> None:
        self.match_tau = match_tau
        self.single_fact_check = single_fact_check
        self.single_fact_fn = single_fact_fn or decomposer_single_fact
        self._embedder = None

    def _get_embedder(self):
        if self._embedder is None:
            try:
                from rag.embedder import get_embedder
                self._embedder = get_embedder()
            except Exception:
                self._embedder = False   # mark unavailable
        return self._embedder if self._embedder is not False else None

    def _entity_matches(self, dec_entity: str, esg_entity: str) -> bool:
        a = dec_entity.lower().strip()
        b = esg_entity.lower().strip()
        return a == b or b in a or a in b

    def _substring_score(self, text_a: str, text_b: str) -> float:
        """Rough overlap score for fallback matching."""
        words_a = set(text_a.lower().split())
        words_b = set(text_b.lower().split())
        if not words_a or not words_b:
            return 0.0
        overlap = len(words_a & words_b)
        return overlap / max(len(words_a), len(words_b))

    def _status_to_str(self, status: EvidenceStatus) -> str:
        return {
            EvidenceStatus.SUPPORTED:    "Supported",
            EvidenceStatus.CONTRADICTED: "Contradicted",
            EvidenceStatus.UNRESOLVED:   "Unresolved",
            EvidenceStatus.UNSUPPORTED:  "Unsupported",
        }.get(status, "Unsupported")

    def _verify_with_embedder(
        self,
        dec_claim: DecomposedClaim,
        candidates: list,   # list of ClaimNode
        embedder,
    ) -> tuple[str, str | None, float | None]:
        """
        Embed dec_claim and all candidates, return (status, claim_id, score).
        """
        texts = [dec_claim.claim_text] + [c.claim_text for c in candidates]
        try:
            vecs = np.array(embedder.embed_documents(texts), dtype=np.float32)
        except Exception:
            return self._verify_fallback(dec_claim, candidates)

        query_vec = vecs[0:1]           # shape (1, dim)
        cand_vecs = vecs[1:]            # shape (n, dim)
        scores = (query_vec @ cand_vecs.T).flatten()

        best_idx = int(np.argmax(scores))
        best_score = float(scores[best_idx])

        if best_score < self.match_tau:
            return LABEL_UNMATCHED, None, best_score

        best_node = candidates[best_idx]
        return self._status_to_str(best_node.status), best_node.claim_id, round(best_score, 3)

    def _verify_fallback(
        self,
        dec_claim: DecomposedClaim,
        candidates: list,
    ) -> tuple[str, str | None, float | None]:
        """Word-overlap matching when embedder unavailable."""
        best_score = 0.0
        best_node = None
        for node in candidates:
            s = self._substring_score(dec_claim.claim_text, node.claim_text)
            if s > best_score:
                best_score = s
                best_node = node

        # Require ≥ 30% word overlap for a fallback match
        if best_score < 0.30 or best_node is None:
            return LABEL_UNMATCHED, None, best_score

        return self._status_to_str(best_node.status), best_node.claim_id, round(best_score, 3)

    def verify(
        self,
        decomposition: DecompositionResult,
        graph: EvidenceStateGraph,
    ) -> VerificationResult:
        """
        Verify each claim in *decomposition* against *graph*.
        Returns a VerificationResult.
        """
        result = VerificationResult(target=decomposition.target)
        result.single_fact_checked = self.single_fact_check
        embedder = self._get_embedder()
        result.fallback_used = embedder is None

        esg_by_entity: dict[str, list] = defaultdict(list)
        for node in graph.claims.values():
            esg_by_entity[node.entity.lower()].append(node)

        single_fact_cache: dict[str, bool | None] = {}

        for dec in decomposition.claims:
            dec.candidate_status = None
            candidates = []
            dec_ent = dec.entity.lower().strip()
            for esg_ent, nodes in esg_by_entity.items():
                if self._entity_matches(dec_ent, esg_ent):
                    candidates.extend(nodes)

            if not candidates:
                dec.verification_status = LABEL_UNMATCHED
                dec.matched_claim_id = None
                dec.match_score = None
                result.unmatched += 1
                result.claims.append(dec)
                continue

            if embedder is not None:
                status, cid, score = self._verify_with_embedder(dec, candidates, embedder)
            else:
                status, cid, score = self._verify_fallback(dec, candidates)

            dec.matched_claim_id = cid
            dec.match_score = score

            if cid is None:
                dec.verification_status = LABEL_UNMATCHED
                result.unmatched += 1
                result.claims.append(dec)
                continue

            # Single-fact test: the status of a multi-fact ESG sentence need not
            # hold for the one fact the report claim states
            if self.single_fact_check:
                if cid not in single_fact_cache:
                    try:
                        single_fact_cache[cid] = self.single_fact_fn(graph.claims[cid].claim_text)
                    except Exception as exc:
                        logger.warning("Single-fact test failed for %s: %s", cid, exc)
                        single_fact_cache[cid] = None
                single = single_fact_cache[cid]
                if single is None:
                    result.single_fact_unknown += 1
                elif not single:
                    dec.verification_status = LABEL_PARTIAL
                    dec.candidate_status = status
                    result.partial += 1
                    result.claims.append(dec)
                    continue

            dec.verification_status = status
            if status == "Supported":
                result.supported += 1
            elif status == "Contradicted":
                result.contradicted += 1
            elif status == "Unresolved":
                result.unresolved += 1
            else:   # a linked claim with the reserved UNSUPPORTED status
                result.unmatched += 1
                dec.verification_status = LABEL_UNMATCHED

            result.claims.append(dec)

        return result


# ── Singleton ─────────────────────────────────────────────────────────────────

_verifier: ClaimVerifier | None = None


def get_verifier(match_tau: float = MATCH_TAU, single_fact_check: bool = True) -> ClaimVerifier:
    global _verifier
    if (
        _verifier is None
        or _verifier.match_tau != match_tau
        or _verifier.single_fact_check != single_fact_check
    ):
        _verifier = ClaimVerifier(match_tau=match_tau, single_fact_check=single_fact_check)
    return _verifier
