"""
Claim Decomposer  —  Phase 5
==============================
Takes a synthesised OSINT report (free text) and decomposes it into atomic
factual claims using the available LLM backend (Gemini / OpenRouter).

This is the top-down counterpart of the Evidence State Graph, which builds
claims bottom-up from tool results.  Together they form a closed loop:

  Tool results ──→ ESG (bottom-up extraction)
                        ↑  verify
  Report text  ──→ ClaimDecomposer ──→ DecomposedClaim list

Each DecomposedClaim carries:
  entity      – the subject of the claim
  claim_type  – coarse category (identity, employment, location, date,
                relationship, financial, legal, technical, other)
  claim_text  – the atomic factual sentence
  polarity    – positive | negative | neutral
  source_sent – the original sentence from the report (for traceability)

Design notes
------------
- JSON-mode prompt: the LLM is asked to return a JSON array.  A regex
  fallback handles cases where the model wraps the JSON in markdown fences.
- Max 60 claims per report: more than that indicates redundancy.
- Graceful fallback: if the LLM call fails, falls back to sentence splitting
  (each sentence becomes one claim with claim_type="unknown").
- No new API quota is consumed during the ablation; calls are made only
  when explicitly running verification.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

_MAX_CLAIMS = 60
_CLAIM_TYPES = {
    "identity", "employment", "location", "date",
    "relationship", "financial", "legal", "technical", "other",
}

_DECOMPOSE_SYSTEM = (
    "You are a fact-extraction assistant. "
    "Given an OSINT intelligence report, extract every distinct atomic factual "
    "claim and return them as a JSON array.  "
    "Each element must have exactly these keys: "
    '  "entity"     (string — the subject of the claim), '
    '  "claim_type" (one of: identity, employment, location, date, '
    "relationship, financial, legal, technical, other), "
    '  "claim_text" (string — one atomic fact, ≤ 25 words), '
    '  "polarity"   (positive | negative | neutral), '
    '  "source_sent" (the verbatim sentence from the report this came from). '
    "Return ONLY the JSON array, no markdown fences, no extra text."
)


# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class DecomposedClaim:
    entity: str
    claim_type: str
    claim_text: str
    polarity: str = "neutral"
    source_sent: str = ""
    # Filled by ClaimVerifier after linking
    verification_status: str | None = None   # Supported/Contradicted/Unresolved/Partial/Unmatched
    matched_claim_id: str | None = None      # ESG claim_id if a match was found
    match_score: float | None = None
    candidate_status: str | None = None      # status of the linked ESG claim when labelled Partial


@dataclass
class DecompositionResult:
    target: str
    claims: list[DecomposedClaim] = field(default_factory=list)
    fallback_used: bool = False
    error: str | None = None

    @property
    def claim_count(self) -> int:
        return len(self.claims)


# ── Decomposer ────────────────────────────────────────────────────────────────

class ClaimDecomposer:
    """
    Decomposes a free-text OSINT report into atomic factual claims.

    Uses the shared GeminiModelService (or LocalModelService) so no
    additional credentials are required.
    """

    def __init__(self) -> None:
        self._model = None   # lazy-loaded

    def _get_model(self):
        if self._model is None:
            from osint_api.services.model_service import get_model_service
            self._model = get_model_service()
        return self._model

    def _llm_decompose(self, report_text: str, target: str) -> list[dict]:
        """
        Call the LLM and parse the returned JSON array of claims.
        Returns a list of raw dicts.
        """
        model = self._get_model()

        # Strip the ESG report block (after the ---) — only decompose narrative
        narrative = report_text.split("\n\n---\n")[0].strip()
        if len(narrative) > 6000:
            narrative = narrative[:6000]

        prompt = (
            f"Target entity: {target}\n\n"
            f"Report:\n{narrative}\n\n"
            "Extract all atomic factual claims as a JSON array."
        )

        # GeminiModelService exposes _call_provider which we cannot use directly.
        # Instead, build messages and call generate_grounded_summary with a
        # decomposition-mode objective.  Simpler: call generate_narrative which
        # accepts a raw prompt string.
        raw = model.generate_narrative(
            f"[SYSTEM: {_DECOMPOSE_SYSTEM}]\n\n{prompt}"
        )

        # Strip markdown fences if present
        raw = raw.strip()
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
        raw = raw.strip()

        return json.loads(raw)

    def _sentence_fallback(self, report_text: str, target: str) -> list[DecomposedClaim]:
        """Split by sentence when the LLM call fails."""
        narrative = report_text.split("\n\n---\n")[0]
        sentences = re.split(r"(?<=[.!?])\s+", narrative.strip())
        claims = []
        for sent in sentences[:_MAX_CLAIMS]:
            sent = sent.strip()
            if len(sent) < 15:
                continue
            claims.append(DecomposedClaim(
                entity=target,
                claim_type="other",
                claim_text=sent[:200],
                polarity="neutral",
                source_sent=sent,
            ))
        return claims

    def decompose(self, report_text: str, target: str) -> DecompositionResult:
        """
        Decompose *report_text* into atomic claims about *target*.

        Returns a DecompositionResult.  On LLM failure, falls back to
        sentence splitting and sets fallback_used=True.
        """
        result = DecompositionResult(target=target)

        try:
            raw_claims = self._llm_decompose(report_text, target)
            if not isinstance(raw_claims, list):
                raise ValueError("LLM returned non-list JSON")

            for item in raw_claims[:_MAX_CLAIMS]:
                if not isinstance(item, dict):
                    continue
                ctype = item.get("claim_type", "other").lower()
                if ctype not in _CLAIM_TYPES:
                    ctype = "other"
                polarity = item.get("polarity", "neutral").lower()
                if polarity not in {"positive", "negative", "neutral"}:
                    polarity = "neutral"
                result.claims.append(DecomposedClaim(
                    entity=str(item.get("entity", target))[:100],
                    claim_type=ctype,
                    claim_text=str(item.get("claim_text", ""))[:300],
                    polarity=polarity,
                    source_sent=str(item.get("source_sent", ""))[:500],
                ))

        except Exception as exc:
            logger.warning("ClaimDecomposer LLM call failed (%s), using fallback", exc)
            result.claims = self._sentence_fallback(report_text, target)
            result.fallback_used = True
            result.error = str(exc)

        return result


# ── Singleton ─────────────────────────────────────────────────────────────────

_decomposer: ClaimDecomposer | None = None


def get_decomposer() -> ClaimDecomposer:
    global _decomposer
    if _decomposer is None:
        _decomposer = ClaimDecomposer()
    return _decomposer
