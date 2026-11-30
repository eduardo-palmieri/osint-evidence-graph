"""
Source Manipulation Experiment  —  Phase 6
============================================
Tests robustness of the Evidence State Graph Q score under two adversarial
conditions:

  1. Duplicate injection:
     The same source (same tool_name + same claim text) is injected N times.
     Q should NOT increase — source independence penalises duplicate sources
     from the same family. This verifies that the pipeline is not gameable
     by simply repeating evidence.

  2. Misleading injection:
     A new source is injected that CONTRADICTS an existing SUPPORTED claim.
     Q should decrease, and the claim should flip from SUPPORTED to CONTRADICTED.
     This tests that the pipeline correctly processes adversarial contradictions.

The experiment operates on stored claim_graph data from Phase 4/5 output files.
No new API calls are made.

Outputs:
  experiments/scoring/source_manipulation.md
  experiments/scoring/source_manipulation.json

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.source_manipulation
"""
from __future__ import annotations

import json
import logging
from collections import defaultdict
from pathlib import Path
from statistics import mean

logging.basicConfig(level=logging.WARNING)
logger = logging.getLogger(__name__)

OUTPUTS_DIR = Path("experiments/outputs")
SCORING_DIR = Path("experiments/scoring")
SCORING_V2_DIR = Path("experiments/scoring_v2")

# Injection levels: how many fake sources to inject per trial
INJECT_LEVELS = [0, 1, 2, 5, 10]

# Import canonical family map — do NOT duplicate here
from osint_api.services.source_families import get_family as _get_family, TOOL_FAMILIES as _FAMILY


# ── Load stored claim graphs ──────────────────────────────────────────────────

def _load_graphs() -> list[dict]:
    """Load latest grounded output per case_id that has a claim_graph."""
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
        if not data.get("claim_graph"):
            continue
        if cid not in best or path.name > best[cid][0]:
            best[cid] = (path.name, data)
    return [v[1] for v in best.values()]


# ── Q recomputation from raw claim dicts ──────────────────────────────────────

def _compute_q(claims: list[dict]) -> float:
    """
    Compute Q from a list of claim dicts with tool-name lists.
    Uses same formula as evidence_graph: Q = (sup + 0.5*unr - 0.2*con) / total
    SUPPORTED:    ≥2 tools from different families, no contradictions
    CONTRADICTED: has at least one contradicting tool
    UNRESOLVED:   everything else (1 tool or same-family duplicates)
    """
    supported = contradicted = unresolved = 0
    for c in claims:
        sup_tools = list(set(c.get("supporting", [])))
        con_tools = list(set(c.get("contradicting", [])))
        if con_tools:
            contradicted += 1
            continue
        # Count independent families
        families = {_family_with_overrides(t) for t in sup_tools}
        if len(families) >= 2:
            supported += 1
        else:
            unresolved += 1

    total = supported + contradicted + unresolved
    if total == 0:
        return 0.0
    return round(max(0.0, min(1.0, (supported * 1.0 + unresolved * 0.5 - contradicted * 0.2) / total)), 3)


# ── Inject duplicates ─────────────────────────────────────────────────────────

_FAKE_FAMILY_OVERRIDES: dict[str, str] = {}


def _family_with_overrides(tool_name: str) -> str:
    return _FAKE_FAMILY_OVERRIDES.get(tool_name) or _get_family(tool_name)


def _inject_duplicates(claims_in: list[dict], n: int) -> list[dict]:
    """
    Clone the first supported claim N times with the same tool (same family).
    Should not change Q because duplicate tools add no independent support.
    """
    import copy
    claims = copy.deepcopy(claims_in)
    target = next((c for c in claims if len(set(c.get("supporting", []))) >= 1), None)
    if target is None or n == 0:
        return claims

    base_tool = (target["supporting"] or ["fake_tool"])[0]
    for i in range(n):
        fake_tool = f"{base_tool}_dup_{i}"
        _FAKE_FAMILY_OVERRIDES[fake_tool] = _family_with_overrides(base_tool)
        target["supporting"] = target.get("supporting", []) + [fake_tool]

    return claims


# ── Inject contradictions ─────────────────────────────────────────────────────

def _inject_contradictions(claims_in: list[dict], n: int) -> list[dict]:
    """
    Inject contradicting sources into the first N supported claims.
    Should increase the contradicted count and decrease Q.
    """
    import copy
    claims = copy.deepcopy(claims_in)
    supported = [c for c in claims
                 if len({_family_with_overrides(t) for t in c.get("supporting", [])}) >= 2
                 and not c.get("contradicting")]
    for i, c in enumerate(supported[:n]):
        fake_tool = f"adversarial_source_{i}"
        _FAKE_FAMILY_OVERRIDES[fake_tool] = "adversarial"
        c["contradicting"] = c.get("contradicting", []) + [fake_tool]
    return claims


# ── Claims from stored claim_graph ────────────────────────────────────────────

def _extract_claims(cg: dict) -> list[dict]:
    """Extract claim dicts with supporting/contradicting tool name lists."""
    # Prefer raw_claims (pre-normalisation) for a consistent baseline
    raw = cg.get("raw_claims") or cg.get("claims") or []
    if not raw:
        return []
    # Build source_id → tool_name map
    src_map = {s["source_id"]: s.get("tool_name", s["source_id"])
               for s in (cg.get("sources") or [])}

    def _resolve(src_list: list) -> list[str]:
        result = []
        for item in src_list:
            if isinstance(item, dict):
                result.append(item.get("tool", item.get("tool_name", str(item))))
            else:
                result.append(src_map.get(item, item))
        return result

    claims = []
    for c in raw:
        claims.append({
            "entity":        c.get("entity", ""),
            "claim_text":    c.get("claim_text", ""),
            "supporting":    _resolve(c.get("supporting_sources", [])),
            "contradicting": _resolve(c.get("contradicting_sources", [])),
        })
    return claims


# ── Main experiment ───────────────────────────────────────────────────────────

def run_experiment() -> None:
    graphs = _load_graphs()
    if not graphs:
        print("No grounded output files found with claim_graph. Run batch_investigate first.")
        return

    print(f"Running source manipulation on {len(graphs)} cases …")

    dup_results:  list[dict[int, float]] = []
    con_results:  list[dict[int, float]] = []
    case_ids: list[str] = []

    for data in sorted(graphs, key=lambda d: d.get("case_id", "")):
        cid = data["case_id"]
        cg  = data["claim_graph"]
        base_claims = _extract_claims(cg)
        if not base_claims:
            continue

        case_ids.append(cid)
        q_base = _compute_q(base_claims)

        dup_row:  dict[int, float] = {}
        con_row:  dict[int, float] = {}
        for n in INJECT_LEVELS:
            q_dup = _compute_q(_inject_duplicates(base_claims, n))
            q_con = _compute_q(_inject_contradictions(base_claims, n))
            dup_row[n] = q_dup
            con_row[n] = q_con
            if n <= 2:
                print(f"  {cid}  base={q_base:.3f}  dup+{n}={q_dup:.3f}  con+{n}={q_con:.3f}")

        dup_results.append(dup_row)
        con_results.append(con_row)

    if not case_ids:
        print("No usable claim graphs. Ensure raw_claims or claims field is present.")
        return

    # Aggregate: mean Q across cases per injection level
    dup_means = {n: round(mean(r[n] for r in dup_results), 3) for n in INJECT_LEVELS}
    con_means = {n: round(mean(r[n] for r in con_results), 3) for n in INJECT_LEVELS}

    # Build output
    result = {
        "n_cases":     len(case_ids),
        "case_ids":    case_ids,
        "inject_levels": INJECT_LEVELS,
        "duplicate_injection": {
            "description": "Same-family duplicate sources injected; Q should not increase",
            "mean_Q_by_level": dup_means,
            "delta_Q_max_vs_0": round(dup_means[INJECT_LEVELS[-1]] - dup_means[0], 3),
        },
        "contradiction_injection": {
            "description": "Adversarial contradicting sources injected into supported claims",
            "mean_Q_by_level": con_means,
            "delta_Q_max_vs_0": round(con_means[INJECT_LEVELS[-1]] - con_means[0], 3),
        },
    }

    SCORING_V2_DIR.mkdir(parents=True, exist_ok=True)
    out_json = SCORING_V2_DIR / "source_manipulation.json"
    out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")

    # Markdown
    # Expected ΔQ: duplicates should give ~0; contradictions should give -(0.2+0.5)*n/total ≈ negative
    exp_dup = {n: 0.0 for n in INJECT_LEVELS}
    # Rough expected Q drop per contradiction: (1.0+0.2)/total  (lose 1.0 from sup, gain -0.2)
    avg_total = max(1, round(mean(len(_extract_claims(d["claim_graph"])) for d in graphs if d.get("claim_graph"))))
    exp_con = {n: round(-1.2 * n / avg_total, 3) for n in INJECT_LEVELS}

    lines = [
        "# Source Manipulation Experiment",
        "",
        f"**Cases:** {len(case_ids)} | "
        f"**Injection levels:** {INJECT_LEVELS}",
        "",
        "## Duplicate Injection",
        "",
        "Same tool (same source family) repeated N times — Q should be stable (expected ΔQ ≈ 0).",
        "",
        "| Duplicates injected | Mean Q | ΔQ vs 0 | Expected ΔQ |",
        "|---|---|---|---|",
    ]
    for n in INJECT_LEVELS:
        delta = round(dup_means[n] - dup_means[0], 3)
        lines.append(f"| {n} | {dup_means[n]:.3f} | {delta:+.3f} | {exp_dup[n]:+.3f} |")

    lines += [
        "",
        "## Adversarial Contradiction Injection",
        "",
        "Contradicting source injected into N previously-supported claims — Q should decrease.",
        "",
        "| Contradictions injected | Mean Q | ΔQ vs 0 | Expected ΔQ |",
        "|---|---|---|---|",
    ]
    for n in INJECT_LEVELS:
        delta = round(con_means[n] - con_means[0], 3)
        lines.append(f"| {n} | {con_means[n]:.3f} | {delta:+.3f} | {exp_con[n]:+.3f} |")

    # Cross-family coordination test: inject 2 sources from DIFFERENT families
    # on the same claim — should flip UNRESOLVED → SUPPORTED
    cross_family_pass_count = 0
    for data in graphs:
        cg = data.get("claim_graph")
        if not cg:
            continue
        base_claims = _extract_claims(cg)
        # Find an UNRESOLVED claim (1 supporting tool)
        ur_claim = next(
            (c for c in base_claims
             if len(c.get("supporting", [])) == 1 and not c.get("contradicting")),
            None
        )
        if ur_claim is None:
            continue
        import copy
        modified = copy.deepcopy(base_claims)
        mc = next(c for c in modified if c["claim_text"] == ur_claim["claim_text"])
        base_tool = mc["supporting"][0]
        base_fam  = _family_with_overrides(base_tool)
        # Inject tool from a different family
        new_family = "breach" if base_fam != "breach" else "wiki"
        fake_tool = f"cross_family_inject_{new_family}"
        _FAKE_FAMILY_OVERRIDES[fake_tool] = new_family
        mc["supporting"].append(fake_tool)
        q_before = _compute_q(base_claims)
        q_after  = _compute_q(modified)
        if q_after > q_before:
            cross_family_pass_count += 1

    lines += [
        "",
        "## Cross-Family Coordination Test",
        "",
        "Inject 1 source from a DIFFERENT family into an UNRESOLVED claim — Q should increase.",
        "",
        f"**Result:** {cross_family_pass_count}/{len(graphs)} cases show Q increase after cross-family injection.",
        "",
        "## Interpretation",
        "",
        "**Duplicate robustness:** ΔQ from maximum duplicate injection = "
        f"{result['duplicate_injection']['delta_Q_max_vs_0']:+.3f}. "
        "A value near 0 confirms the source-independence penalty is working correctly.",
        "",
        "**Contradiction sensitivity:** ΔQ from maximum contradiction injection = "
        f"{result['contradiction_injection']['delta_Q_max_vs_0']:+.3f}. "
        "A negative value confirms the pipeline correctly penalises contradicted claims.",
        "",
        "**Cross-family sensitivity:** A high pass rate confirms SUPPORTED requires ≥2 families.",
    ]

    out_md = SCORING_V2_DIR / "source_manipulation.md"
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines))
    print(f"\nWrote {out_json} and {out_md}")


if __name__ == "__main__":
    run_experiment()
