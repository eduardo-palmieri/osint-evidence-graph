"""
Offline A/B Rescoring  —  Phase 6 fix
=======================================
Loads stored ToolResults from experiments/outputs/ and re-scores each case
under two independence rules:

  rule_A = "family"  (paper §3.3 — ≥2 distinct source families)
  rule_B = "source"  (legacy  — ≥2 independent source nodes)

Outputs comparison table to experiments/scoring_v2/rescore_offline.json
and experiments/scoring_v2/rescore_offline.md

NO API calls — operates entirely on stored JSON files.

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.rescore_offline
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from statistics import mean, stdev

logging.basicConfig(level=logging.WARNING)
logger = logging.getLogger(__name__)

OUTPUTS_DIR   = Path("experiments/outputs")
SCORING_V2    = Path("experiments/scoring_v2")


def _load_latest_per_case() -> list[dict]:
    """Load most-recent grounded output per case_id that has raw_tool_results."""
    best: dict[str, tuple[str, dict]] = {}
    for path in sorted(OUTPUTS_DIR.glob("*.json")):
        if path.name.startswith("batch_run_summary"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        cid = data.get("case_id")
        if not cid or data.get("mode") != "grounded":
            continue
        # Accept files with either raw_tool_results (new) or claim_graph (old)
        if not (data.get("raw_tool_results") or data.get("claim_graph")):
            continue
        if cid not in best or path.name > best[cid][0]:
            best[cid] = (path.name, data)
    return [v[1] for v in best.values()]


def _rescore_from_tool_results(raw_tool_results: list[dict], rule: str) -> dict:
    """
    Reconstruct an EvidenceStateGraph from stored hit dicts and return
    the evidence_gaps() dict under the given independence_rule.
    """
    from osint_api.schemas import EvidenceHit, ToolResult
    from osint_api.services.evidence_graph import EvidenceStateGraph, LEGACY_BATCH_CONFIG

    # Reproduce the configuration of the reported batch runs (paper Table 7);
    # only the independence rule varies between the two scorings.
    legacy = {k: v for k, v in LEGACY_BATCH_CONFIG.items() if k != "independence_rule"}

    tool_results: list[ToolResult] = []
    for tr_dict in raw_tool_results:
        hits = [
            EvidenceHit(
                entity=h.get("entity", ""),
                entity_type=h.get("entity_type", "general"),
                title=h.get("entity", ""),
                summary=h.get("summary", ""),
                confidence=h.get("confidence", 0.5),
                source_url=h.get("source_url"),
                timestamp=h.get("timestamp"),
            )
            for h in tr_dict.get("hits", [])
        ]
        tool_results.append(ToolResult(
            source=tr_dict["source"],
            query="",
            success=tr_dict.get("success", True),
            hits=hits,
            errors=tr_dict.get("errors", []),
        ))

    graph = EvidenceStateGraph.from_tool_results(
        target="offline",
        target_type="query",
        tool_results=tool_results,
        _skip_normalisation=True,
        independence_rule=rule,
        **legacy,
    )
    return graph.evidence_gaps()


def _rescore_from_claim_graph(cg: dict, rule: str) -> dict:
    """
    Fall back to rescoring directly from stored claim_graph claim dicts
    when raw_tool_results are not available (older output files).
    Uses the shared Q formula with the requested rule.
    """
    from osint_api.services.source_families import get_family

    claims = cg.get("claims") or []
    src_map = {s["source_id"]: s for s in (cg.get("sources") or [])}

    n_sup = n_unr = n_con = n_unp = 0
    for c in claims:
        raw_sup = c.get("supporting_sources") or []
        raw_con = c.get("contradicting_sources") or []
        if raw_sup and isinstance(raw_sup[0], dict):
            sup_tools = [x.get("tool", x.get("tool_name", "")) for x in raw_sup]
            con_tools = [x.get("tool", x.get("tool_name", "")) for x in raw_con]
        else:
            sup_tools = [src_map.get(sid, {}).get("tool_name", sid) for sid in raw_sup]
            con_tools = [src_map.get(sid, {}).get("tool_name", sid) for sid in raw_con]

        if not sup_tools:
            n_unp += 1
        elif con_tools:
            n_con += 1
        else:
            if rule == "family":
                families = {get_family(t) for t in sup_tools}
                if len(families) >= 2:
                    n_sup += 1
                else:
                    n_unr += 1
            else:
                if len(set(sup_tools)) >= 2:
                    n_sup += 1
                else:
                    n_unr += 1

    total = n_sup + n_unr + n_con + n_unp
    q = round(max(0.0, min(1.0, (n_sup * 1.0 + n_unr * 0.5 - n_con * 0.2) / total)), 3) if total else 0.0
    return {
        "sufficiency_score": q,
        "supported": n_sup, "unresolved": n_unr,
        "contradicted": n_con, "unsupported": n_unp,
        "total_claims": total,
    }


def run() -> None:
    cases = _load_latest_per_case()
    if not cases:
        print("No suitable output files found in experiments/outputs/")
        return

    print(f"Rescoring {len(cases)} cases under family vs source rule …")

    rows = []
    for data in sorted(cases, key=lambda d: d.get("case_id", "")):
        cid = data["case_id"]
        rtr = data.get("raw_tool_results")
        cg  = data.get("claim_graph")

        if rtr:
            gaps_a = _rescore_from_tool_results(rtr, "family")
            gaps_b = _rescore_from_tool_results(rtr, "source")
        elif cg:
            gaps_a = _rescore_from_claim_graph(cg, "family")
            gaps_b = _rescore_from_claim_graph(cg, "source")
        else:
            continue

        rows.append({
            "case_id":         cid,
            "target_type":     data.get("target_type", ""),
            "Q_family":        gaps_a["sufficiency_score"],
            "Q_source":        gaps_b["sufficiency_score"],
            "delta_Q":         round(gaps_a["sufficiency_score"] - gaps_b["sufficiency_score"], 3),
            "nS_family":       gaps_a["supported"],
            "nS_source":       gaps_b["supported"],
            "nU_family":       gaps_a["unresolved"],
            "nU_source":       gaps_b["unresolved"],
            "nC":              gaps_a["contradicted"],
            "total_claims":    gaps_a["total_claims"],
        })
        print(
            f"  {cid:>4}  Q_family={gaps_a['sufficiency_score']:.3f}  "
            f"Q_source={gaps_b['sufficiency_score']:.3f}  "
            f"ΔQ={gaps_a['sufficiency_score']-gaps_b['sufficiency_score']:+.3f}  "
            f"nS(family/source)={gaps_a['supported']}/{gaps_b['supported']}"
        )

    if not rows:
        print("No rows to report.")
        return

    q_a = [r["Q_family"] for r in rows]
    q_b = [r["Q_source"] for r in rows]
    ns_a = [r["nS_family"] for r in rows]
    ns_b = [r["nS_source"] for r in rows]

    summary = {
        "n_cases":         len(rows),
        "mean_Q_family":   round(mean(q_a), 3),
        "mean_Q_source":   round(mean(q_b), 3),
        "mean_delta_Q":    round(mean(r["delta_Q"] for r in rows), 3),
        "std_delta_Q":     round(stdev(r["delta_Q"] for r in rows), 3) if len(rows) > 1 else 0.0,
        "mean_nS_family":  round(mean(ns_a), 1),
        "mean_nS_source":  round(mean(ns_b), 1),
        "mean_nS_drop_pct": round(
            100.0 * (mean(ns_b) - mean(ns_a)) / max(1, mean(ns_b)), 1
        ),
    }
    result = {"summary": summary, "rows": rows}

    SCORING_V2.mkdir(parents=True, exist_ok=True)
    out_json = SCORING_V2 / "rescore_offline.json"
    out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")

    lines = [
        "# Offline Rescore: Family Rule vs Source Rule",
        "",
        f"**Cases:** {summary['n_cases']}",
        "",
        "## Summary",
        "",
        f"| Metric | Family rule | Source rule |",
        f"|---|---|---|",
        f"| Mean Q | {summary['mean_Q_family']:.3f} | {summary['mean_Q_source']:.3f} |",
        f"| Mean nS (SUPPORTED) | {summary['mean_nS_family']:.1f} | {summary['mean_nS_source']:.1f} |",
        f"| Mean ΔQ (family − source) | {summary['mean_delta_Q']:+.3f} | — |",
        f"| Std ΔQ | {summary['std_delta_Q']:.3f} | — |",
        f"| nS drop (family vs source) | {summary['mean_nS_drop_pct']:+.1f}% | — |",
        "",
        "## Per-Case Results",
        "",
        "| Case | Type | Q (family) | Q (source) | ΔQ | nS(f) | nS(s) | nC |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['case_id']} | {r['target_type']} "
            f"| {r['Q_family']:.3f} | {r['Q_source']:.3f} "
            f"| {r['delta_Q']:+.3f} | {r['nS_family']} | {r['nS_source']} | {r['nC']} |"
        )

    out_md = SCORING_V2 / "rescore_offline.md"
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nWrote {out_json} and {out_md}")
    print(f"Mean Q: family={summary['mean_Q_family']:.3f}  source={summary['mean_Q_source']:.3f}  "
          f"ΔQ={summary['mean_delta_Q']:+.3f}")


if __name__ == "__main__":
    run()
