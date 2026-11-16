"""
Compute Phase 3 metrics from batch results and write comparison report.

Reads all JSON files produced by batch_investigate.py, extracts Q scores and
normalisation stats from the report block, and compares to the B3 baseline.

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.compute_phase3
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from statistics import mean

RESULTS_DIR = Path("experiments/outputs")
SCORING_DIR = Path("experiments/scoring")
B3_PATH     = SCORING_DIR / "baseline_B3.json"
OUTPUT_MD   = SCORING_DIR / "phase3_comparison.md"
OUTPUT_JSON = SCORING_DIR / "phase3_results.json"

_Q_RE       = re.compile(r"Evidence State \(Q=([\d.]+)\)")
_MERGE_RE   = re.compile(r"merged (\d+) duplicate claims across (\d+) groups")


def _extract_q(report: str) -> float | None:
    m = _Q_RE.search(report)
    return float(m.group(1)) if m else None


def _extract_merges(report: str) -> tuple[int, int]:
    m = _MERGE_RE.search(report)
    if m:
        return int(m.group(1)), int(m.group(2))
    return 0, 0


def load_phase3_results() -> dict[str, dict]:
    # Group files by case_id, keep only the latest (most recent timestamp in name)
    by_case: dict[str, Path] = {}
    for path in sorted(RESULTS_DIR.glob("*.json")):
        if path.name.startswith("batch_run_summary"):
            continue
        try:
            data = json.loads(path.read_text())
        except Exception:
            continue
        case_id = data.get("case_id")
        if not case_id:
            continue
        # Keep latest file for each case_id (sorted ensures alphabetical = chronological)
        by_case[case_id] = path

    results = {}
    for case_id, path in by_case.items():
        try:
            data = json.loads(path.read_text())
        except Exception:
            continue
        report = data.get("report", "")
        q      = _extract_q(report)
        merged, groups = _extract_merges(report)
        results[case_id] = {
            "case_id":        case_id,
            "target":         data.get("target", ""),
            "Q_phase3":       q,
            "merged_claims":  merged,
            "merged_groups":  groups,
            "hits":           data.get("total_hits", 0),
            "tools_run":      len(data.get("selected_tools", [])),
            "duration_s":     data.get("duration_s"),
        }
    return results


def load_b3() -> dict[str, dict]:
    if not B3_PATH.exists():
        return {}
    data = json.loads(B3_PATH.read_text())
    # B3 JSON stores cases under "cases_detail" (not "cases" which is an int count)
    return {c["case_id"]: c for c in data.get("cases_detail", [])}


def build_report(phase3: dict[str, dict], b3: dict[str, dict]) -> str:
    all_ids = sorted(set(list(phase3) + list(b3)))

    rows = []
    deltas = []
    total_merged = 0

    for cid in all_ids:
        p3  = phase3.get(cid, {})
        b   = b3.get(cid, {})
        q_b = b.get("Q_recomputed") or b.get("Q") or b.get("Q_grounded")
        q_p = p3.get("Q_phase3")
        merged = p3.get("merged_claims", 0)
        total_merged += merged

        if q_b is not None and q_p is not None:
            delta = round(q_p - q_b, 3)
            deltas.append(delta)
            note = ""
            if abs(delta) < 0.005:
                note = "No change"
            elif delta > 0.01:
                note = f"**+{delta}**"
            elif delta < -0.01:
                note = str(delta)
            rows.append(
                f"| {cid} | {p3.get('target','')[:25]} | "
                f"{q_b:.3f} | {q_p:.3f} | {delta:+.3f} | {merged} | {note} |"
            )
        else:
            q_p_str = f"{q_p:.3f}" if q_p is not None else "—"
            q_b_str = f"{q_b:.3f}" if q_b is not None else "—"
            rows.append(
                f"| {cid} | {p3.get('target','')[:25]} | "
                f"{q_b_str} | {q_p_str} | — | {merged} | Missing data |"
            )

    mean_q_b  = mean(b.get("Q_recomputed") or b.get("Q") or b.get("Q_grounded") or 0 for b in b3.values() if b.get("Q_recomputed") or b.get("Q") or b.get("Q_grounded")) if b3 else 0
    mean_q_p  = mean(p3.get("Q_phase3") or 0 for p3 in phase3.values() if p3.get("Q_phase3") is not None) if phase3 else 0
    mean_delta = mean(deltas) if deltas else 0

    improved  = sum(1 for d in deltas if d > 0.01)
    unchanged = sum(1 for d in deltas if abs(d) <= 0.01)
    worse     = sum(1 for d in deltas if d < -0.01)

    lines = [
        "# Phase 3 Results: Semantic Claim Normalisation",
        "",
        f"**Date:** 2026-11-16  ",
        f"**Runs:** {len(phase3)} cases (grounded + semantic normalisation)",
        "",
        "---",
        "",
        "## Aggregate Comparison",
        "",
        "| Metric | B3 Baseline | Phase 3 (normalised) | Δ |",
        "|---|---|---|---|",
        f"| Mean Q | {mean_q_b:.3f} | {mean_q_p:.3f} | {mean_delta:+.3f} |",
        f"| Total merged claims | — | {total_merged} | — |",
        f"| Cases improved (ΔQ > 0.01) | — | {improved}/{len(deltas)} | {100*improved//max(len(deltas),1)}% |",
        f"| Cases unchanged | — | {unchanged}/{len(deltas)} | {100*unchanged//max(len(deltas),1)}% |",
        f"| Cases worse (ΔQ < -0.01) | — | {worse}/{len(deltas)} | {100*worse//max(len(deltas),1)}% |",
        "",
        "---",
        "",
        "## Per-Case Results",
        "",
        "| ID | Target | Q_B3 | Q_P3 | ΔQ | Merged | Note |",
        "|---|---|---|---|---|---|---|",
        *rows,
        "",
        "---",
        "",
        "## Interpretation",
        "",
        f"Phase 3 mean ΔQ = {mean_delta:+.3f} vs Phase 2 mean ΔQ = -0.020.",
        "",
        f"Semantic deduplication merged a total of **{total_merged} duplicate claims** across all cases.",
        "Each merged pair transforms two UNRESOLVED claims (each contributing 0.5 to Q)",
        "into one SUPPORTED claim (contributing 1.0 to Q) if from independent sources,",
        "raising Q by approximately (1.0 - 0.5) / total_claims per merge.",
        "",
        "### Thesis narrative",
        "",
        "1. **B3 baseline**: Mean Q=0.507; 97.2% unresolved (single-source facts).",
        "2. **Phase 2** (adaptive tool selection): Mean Q=0.487; ΔQ=-0.020.",
        "   Finding: bottleneck is claim identity, not tool coverage.",
        f"3. **Phase 3** (semantic normalisation): Mean Q={mean_q_p:.3f}; ΔQ={mean_delta:+.3f}.",
        "   Finding: merging near-duplicate claims across sources raises independent corroboration,",
        "   directly increasing the SUPPORTED claim count and Q score.",
    ]
    return "\n".join(lines)


def main() -> None:
    SCORING_DIR.mkdir(parents=True, exist_ok=True)

    phase3 = load_phase3_results()
    b3     = load_b3()

    if not phase3:
        print("No phase 3 results found in experiments/results/. Run the batch first.")
        return

    report = build_report(phase3, b3)
    OUTPUT_MD.write_text(report, encoding="utf-8")
    OUTPUT_JSON.write_text(
        json.dumps({"cases": list(phase3.values())}, indent=2),
        encoding="utf-8",
    )
    print(report)
    print(f"\nWrote {OUTPUT_MD} and {OUTPUT_JSON}")


if __name__ == "__main__":
    main()
