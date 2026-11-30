"""
Calibrated Generation  —  Phase 4b
====================================
Addresses L5: "No uncertainty propagation to report generation"

The grounded summary prompt does not vary with evidence quality. A report
generated from Q=0.9 (many corroborated facts) should read differently from
one generated from Q=0.3 (mostly single-source, unverified claims).

This module injects Q-calibrated hedging instructions and a structured
evidence preamble into the generation prompt so the LLM produces language
appropriate to the actual certainty of the evidence.

Calibration tiers
-----------------
  Q ≥ 0.70  HIGH      Corroborated evidence. Confident language is appropriate.
  Q ≥ 0.45  MODERATE  Mixed evidence. Distinguish confirmed vs reported claims.
  Q ≥ 0.25  LOW       Mostly unverified. Attribute claims to sources explicitly.
  Q <  0.25  MINIMAL  Insufficient evidence. Lead with that fact prominently.

The calibration adds three elements to every generate_grounded_summary call:

  1. Tier label in the system/instruction preamble
  2. Hedge words injected into the generation vocabulary hint
  3. Structured evidence block sorted by status: SUPPORTED → UNRESOLVED → CONTRADICTED
     (the model sees high-confidence facts first, reducing recency/order bias)

Integration
-----------
  Called from orchestrator.investigate() just before generate_grounded_summary:

    from osint_api.services.calibrated_generation import calibrate_evidence_lines
    evidence_lines, calibration_prefix = calibrate_evidence_lines(
        evidence_lines, evidence_graph
    )

  The calibration_prefix is prepended to the objective string passed to the
  model service, so no changes are needed in ModelService itself.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from osint_api.services.evidence_graph import EvidenceStateGraph


# ── Calibration tiers ─────────────────────────────────────────────────────────

@dataclass(frozen=True)
class _Tier:
    name: str
    q_min: float
    hedge: str          # Vocabulary hint for the LLM
    lead: str           # First sentence added to the report preamble

_TIERS: list[_Tier] = [
    _Tier(
        name="HIGH",
        q_min=0.70,
        hedge="",
        lead=(
            "Evidence quality is HIGH (multiple independent sources corroborate key claims). "
            "State confirmed facts directly."
        ),
    ),
    _Tier(
        name="MODERATE",
        q_min=0.45,
        hedge="reportedly, according to sources, is believed to",
        lead=(
            "Evidence quality is MODERATE (some claims corroborated; others single-source). "
            "Distinguish confirmed facts from reported claims. "
            "Use hedging language for single-source claims."
        ),
    ),
    _Tier(
        name="LOW",
        q_min=0.25,
        hedge="reportedly, allegedly, according to [source], unconfirmed reports suggest",
        lead=(
            "Evidence quality is LOW (most claims are single-source and unverified). "
            "Attribute every claim to its source explicitly. "
            "Do not present unverified claims as established facts."
        ),
    ),
    _Tier(
        name="MINIMAL",
        q_min=0.0,
        hedge="limited sources suggest, it is alleged but unconfirmed, single-source claim",
        lead=(
            "Evidence quality is MINIMAL (insufficient corroboration). "
            "Open the report by stating that evidence is limited. "
            "List only what sources explicitly state; do not infer."
        ),
    ),
]


def _get_tier(q: float) -> _Tier:
    for tier in _TIERS:
        if q >= tier.q_min:
            return tier
    return _TIERS[-1]


# ── Status-sorted evidence lines ──────────────────────────────────────────────

def _sort_evidence_lines(
    evidence_lines: list[str],
    graph: "EvidenceStateGraph",
) -> list[str]:
    """
    Re-order evidence lines so SUPPORTED claims appear first, then UNRESOLVED,
    then CONTRADICTED. Within each group, order is preserved (tool order).

    Lines that don't match a ClaimNode (e.g. error/no-hit messages) are
    placed at the end.
    """
    from osint_api.services.evidence_graph import EvidenceStatus

    # Build a source→status map from the graph
    source_status: dict[str, int] = {}
    for claim in graph.claims.values():
        priority = {
            EvidenceStatus.SUPPORTED: 0,
            EvidenceStatus.UNRESOLVED: 1,
            EvidenceStatus.CONTRADICTED: 2,
            EvidenceStatus.UNSUPPORTED: 3,
        }.get(claim.status, 1)
        for sid in claim.supporting_sources + claim.contradicting_sources:
            # Keep the best (lowest) priority already seen for this source
            if sid not in source_status or priority < source_status[sid]:
                source_status[sid] = priority

    def _line_priority(line: str) -> int:
        # Extract source name from "Source: X | ..."
        if line.startswith("Source: "):
            src = line.split(" | ")[0].replace("Source: ", "").strip()
            return source_status.get(src, 1)
        return 4  # error/no-hit messages go last

    return sorted(evidence_lines, key=_line_priority)


# ── Public API ────────────────────────────────────────────────────────────────

def calibrate_evidence_lines(
    evidence_lines: list[str],
    graph: "EvidenceStateGraph",
) -> tuple[list[str], str]:
    """
    Return (sorted_evidence_lines, calibration_prefix).

    calibration_prefix is a string to prepend to the objective/instruction
    passed to the model service, injecting tier-appropriate hedging guidance.

    Parameters
    ----------
    evidence_lines : list[str]
        Raw evidence lines from EvidenceStateGraph.to_evidence_lines().
    graph : EvidenceStateGraph
        The constructed graph (used for Q score and status sorting).

    Returns
    -------
    sorted_lines : list[str]
        Evidence lines sorted by claim status (SUPPORTED first).
    calibration_prefix : str
        Instruction prefix encoding evidence tier and hedge vocabulary.
    """
    q = graph.sufficiency_score()
    tier = _get_tier(q)
    gaps = graph.evidence_gaps()

    supported    = gaps.get("supported", 0)
    contradicted = gaps.get("contradicted", 0)
    total        = gaps.get("total_claims", 0)

    conflict_note = ""
    if contradicted > 0:
        conflict_note = (
            f" WARNING: {contradicted} contradicted claim(s) detected — "
            "flag these conflicts explicitly in the report."
        )

    prefix = (
        f"[EVIDENCE CALIBRATION: Q={q:.2f}, tier={tier.name}] "
        f"{tier.lead}"
        f" ({supported}/{total} claims independently corroborated.)"
        f"{conflict_note}"
    )
    if tier.hedge:
        prefix += f" Preferred hedge vocabulary: {tier.hedge}."

    sorted_lines = _sort_evidence_lines(evidence_lines, graph)
    return sorted_lines, prefix


def apply_calibration_to_objective(objective: str, prefix: str) -> str:
    """Prepend calibration prefix to the investigation objective string."""
    return f"{prefix}\n\nObjective: {objective}"


def write_hedge_strings_json(output_path: str | None = None) -> dict:
    """
    Serialise the hedge string table to JSON for the paper appendix.

    Returns the dict (also writes to output_path when given).
    Used by compute_stats_v2.py and cited in the paper as Table A1.
    """
    import json
    from pathlib import Path

    data = {
        "description": (
            "Calibrated-generation hedge strings by evidence quality tier. "
            "Injected into the report-generation prompt via calibrate_evidence_lines()."
        ),
        "tiers": [
            {
                "name":  t.name,
                "q_min": t.q_min,
                "lead":  t.lead,
                "hedge": t.hedge or "(none — confident language appropriate)",
            }
            for t in _TIERS
        ],
    }

    if output_path:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")

    return data
