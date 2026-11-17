"""
Claim Verifier  —  Phase 5
============================
Links each DecomposedClaim (from the LLM narrative) back to the
Evidence State Graph and assigns a verification status:

  SUPPORTED    – matched ESG node has status SUPPORTED (≥2 independent sources)
  CONTRADICTED – matched ESG node has status CONTRADICTED
  UNRESOLVED   – matched ESG node has status UNRESOLVED (1 source)
  UNSUPPORTED  – no matching ESG node at all (claim in report has no evidence)

Matching strategy
-----------------
1. Filter ESG claims by entity similarity:
     entity_match = claim.entity.lower() == esg_claim.entity.lower()
     OR the ESG entity appears as a substring of the report claim entity
2. Within the entity-matched set, embed both the decomposed claim_text and
   the ESG claim_text using BAAI/bge-base-en-v1.5.
3. Best-match cosine similarity ≥ MATCH_TAU (default 0.70) → linked.
4. If no ESG claims exist for the entity, the claim is UNSUPPORTED.

Fallback (no embedder)
----------------------
Exact substring overlap between the claim texts is used instead of
cosine similarity.  This reliably catches paraphrase-style matches.

Output
------
VerificationResult carries:
  - Per-claim DecomposedClaim with verification_status, matched_claim_id,
    match_score filled in.
  - Aggregate counts: supported, contradicted, unresolved, unsupported.
  - hallucination_rate = unsupported / total  (claims in report with no evidence)
  - verification_score = (supported + 0.5*unresolved) / total
    (analogous to Q but over decomposed claims rather than ESG nodes)
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

import numpy as np

from osint_api.services.claim_decomposer import DecomposedClaim, DecompositionResult
from osint_api.services.evidence_graph import EvidenceStateGraph, EvidenceStatus

logger = logging.getLogger(__name__)

MATCH_TAU: float = 0.70   # minimum cosine similarity to link a claim to an ESG node


# ── Result model ──────────────────────────────────────────────────────────────

@dataclass
class VerificationResult:
    target: str
    claims: list[DecomposedClaim] = field(default_factory=list)
    supported: int = 0
    contradicted: int = 0
    unresolved: int = 0
    unsupported: int = 0
    fallback_used: bool = False   # True if embedding unavailable → substring match

    @property
    def total(self) -> int:
        return len(self.claims)

    @property
    def hallucination_rate(self) -> float:
        if self.total == 0:
            return 0.0
        return round(self.unsupported / self.total, 3)

    @property
    def verification_score(self) -> float:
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
            "unsupported": self.unsupported,
            "hallucination_rate": self.hallucination_rate,
            "verification_score": self.verification_score,
            "fallback_used": self.fallback_used,
            "claims": [
                {
                    "entity": c.entity,
                    "claim_type": c.claim_type,
                    "claim_text": c.claim_text,
                    "polarity": c.polarity,
                    "verification_status": c.verification_status,
                    "matched_claim_id": c.matched_claim_id,
                    "match_score": c.match_score,
                }
                for c in self.claims
            ],
        }


# ── Verifier ──────────────────────────────────────────────────────────────────

class ClaimVerifier:
    """
    Links DecomposedClaims to ESG nodes and assigns verification status.
    """

    def __init__(self, match_tau: float = MATCH_TAU) -> None:
        self.match_tau = match_tau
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
            return "Unsupported", None, best_score

        best_node = candidates[best_idx]
        return self._status_to_str(best_node.status), best_node.claim_id, round(best_score, 3)

    def _verify_fallback(
        self,
        dec_claim: DecomposedClaim,
        candidates: list,
    ) -> tuple[str, str | None, float | None]:
        """Substring-overlap matching when embedder unavailable."""
        best_score = 0.0
        best_node = None
        for node in candidates:
            s = self._substring_score(dec_claim.claim_text, node.claim_text)
            if s > best_score:
                best_score = s
                best_node = node

        # Require ≥ 30% word overlap for a fallback match
        if best_score < 0.30 or best_node is None:
            return "Unsupported", None, best_score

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
        embedder = self._get_embedder()
        result.fallback_used = embedder is None

        # Build a dict: entity_key → list[ClaimNode]
        from collections import defaultdict
        esg_by_entity: dict[str, list] = defaultdict(list)
        for node in graph.claims.values():
            esg_by_entity[node.entity.lower()].append(node)

        for dec in decomposition.claims:
            # Gather candidate ESG nodes by entity similarity
            candidates = []
            dec_ent = dec.entity.lower().strip()
            for esg_ent, nodes in esg_by_entity.items():
                if self._entity_matches(dec_ent, esg_ent):
                    candidates.extend(nodes)

            if not candidates:
                dec.verification_status = "Unsupported"
                dec.matched_claim_id = None
                dec.match_score = None
                result.unsupported += 1
                result.claims.append(dec)
                continue

            if embedder is not None:
                status, cid, score = self._verify_with_embedder(dec, candidates, embedder)
            else:
                status, cid, score = self._verify_fallback(dec, candidates)

            dec.verification_status = status
            dec.matched_claim_id = cid
            dec.match_score = score

            if status == "Supported":
                result.supported += 1
            elif status == "Contradicted":
                result.contradicted += 1
            elif status == "Unresolved":
                result.unresolved += 1
            else:
                result.unsupported += 1

            result.claims.append(dec)

        return result


# ── Singleton ─────────────────────────────────────────────────────────────────

_verifier: ClaimVerifier | None = None


def get_verifier(match_tau: float = MATCH_TAU) -> ClaimVerifier:
    global _verifier
    if _verifier is None or _verifier.match_tau != match_tau:
        _verifier = ClaimVerifier(match_tau=match_tau)
    return _verifier
