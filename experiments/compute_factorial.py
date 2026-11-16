"""
2×2 Factorial Analysis  —  Phase 4
=====================================
Compares all four experimental conditions:

  Condition A  grounded  no-normalisation   B3 baseline (Phase 1)
  Condition B  adaptive  no-normalisation   Phase 2
  Condition C  grounded  normalised         Phase 3
  Condition D  adaptive  normalised         Phase 4   ← the new run

For each case the latest result file per (case_id, mode) is used.
Outputs:
  experiments/scoring/factorial_analysis.md
  experiments/scoring/factorial_analysis.json

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.compute_factorial
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from statistics import mean, stdev

OUTPUTS_DIR = Path("experiments/outputs")
SCORING_DIR = Path("experiments/scoring")
B3_PATH     = SCORING_DIR / "baseline_B3.json"
OUT_MD      = SCORING_DIR / "factorial_analysis.md"
OUT_JSON    = SCORING_DIR / "factorial_analysis.json"

_Q_RE    = re.compile(r"Evidence State \(Q=([\d.]+)\)")
_MERGE_RE = re.compile(r"merged (\d+) duplicate claims")


def _q(report: str) -> float | None:
    m = _Q_RE.search(report)
    return float(m.group(1)) if m else None


def _merges(report: str) -> int:
    m = _MERGE_RE.search(report)
    return int(m.group(1)) if m else 0


def load_outputs() -> dict[tuple[str, str], dict]:
    """
    Returns dict keyed by (case_id, mode) → latest result dict.
    """
    best: dict[tuple[str, str], tuple[str, dict]] = {}
    for path in sorted(OUTPUTS_DIR.glob("*.json")):
        if path.name.startswith("batch_run_summary"):
            continue
        try:
            data = json.loads(path.read_text())
        except Exception:
            continue
        cid  = data.get("case_id")
        mode = data.get("mode", "grounded")
        if not cid:
            continue
        key = (cid, mode)
        # sorted() gives lexicographic order on filenames; last = latest timestamp
        if key not in best or path.name > best[key][0]:
            best[key] = (path.name, data)
    return {k: v[1] for k, v in best.items()}


def load_b3_map() -> dict[str, float]:
    """case_id → Q_recomputed from B3 JSON."""
    if not B3_PATH.exists():
        return {}
    data = json.loads(B3_PATH.read_text())
    return {c["case_id"]: c.get("Q_recomputed", 0.0) for c in data.get("cases_detail", [])}


def _safe_mean(vals: list[float]) -> float:
    return round(mean(vals), 3) if vals else float("nan")


def _safe_stdev(vals: list[float]) -> float:
    return round(stdev(vals), 3) if len(vals) >= 2 else float("nan")


def build_report(outputs: dict, b3: dict[str, float]) -> tuple[str, dict]:
    all_ids = sorted(b3.keys())

    rows = []
    cond_a, cond_b, cond_c, cond_d = [], [], [], []
    case_data = []

    for cid in all_ids:
        q_a = b3.get(cid)
        r_b = outputs.get((cid, "adaptive"))
        r_c = outputs.get((cid, "grounded"))

        # Phase 2 (adaptive, no normalisation): use the Phase 2 adaptive result
        # Phase 2 was run before normalisation was added — but all files have same
        # mode="adaptive". We distinguish by run_at date: Phase 2 = Nov 13, Phase 4 = Nov 16.
        # Strategy: pick oldest adaptive result for cond_b, newest for cond_d.
        adaptive_files = sorted(
            [v for (c, m), v in outputs.items() if c == cid and m == "adaptive"],
            key=lambda d: d.get("run_at", ""),
        )
        r_b_data = adaptive_files[0] if adaptive_files else None   # oldest = Phase 2
        r_d_data = adaptive_files[-1] if adaptive_files else None  # newest = Phase 4

        # Grounded runs: oldest = B3 (pre-normalisation), newest = Phase 3 (normalised)
        grounded_files = sorted(
            [v for (c, m), v in outputs.items() if c == cid and m == "grounded"],
            key=lambda d: d.get("run_at", ""),
        )
        r_c_data = grounded_files[-1] if grounded_files else None  # latest grounded = Phase 3

        q_b = _q(r_b_data["report"]) if r_b_data else None
        q_c = _q(r_c_data["report"]) if r_c_data else None
        q_d = _q(r_d_data["report"]) if r_d_data else None
        merges_d = _merges(r_d_data["report"]) if r_d_data else 0

        def _fmt(v): return f"{v:.3f}" if v is not None else "—"

        def _delta(base, new):
            if base is None or new is None:
                return "—"
            d = new - base
            return f"{d:+.3f}" if abs(d) > 0.001 else "+0.000"

        rows.append(
            f"| {cid} | {_fmt(q_a)} | {_fmt(q_b)} | {_fmt(q_c)} | {_fmt(q_d)} "
            f"| {_delta(q_a, q_b)} | {_delta(q_a, q_c)} | {_delta(q_a, q_d)} "
            f"| {merges_d} |"
        )

        if q_a is not None: cond_a.append(q_a)
        if q_b is not None: cond_b.append(q_b)
        if q_c is not None: cond_c.append(q_c)
        if q_d is not None: cond_d.append(q_d)

        case_data.append({
            "case_id": cid,
            "Q_A_grounded_base": q_a,
            "Q_B_adaptive_base": q_b,
            "Q_C_grounded_norm": q_c,
            "Q_D_adaptive_norm": q_d,
            "merges_D": merges_d,
        })

    ma, mb, mc, md = _safe_mean(cond_a), _safe_mean(cond_b), _safe_mean(cond_c), _safe_mean(cond_d)

    # Main effect: normalisation = mean(C,D) - mean(A,B)
    norm_effect = round(mean(cond_c + cond_d) - mean(cond_a + cond_b), 3) if (cond_c + cond_d) and (cond_a + cond_b) else float("nan")
    # Main effect: adaptive = mean(B,D) - mean(A,C)
    adap_effect = round(mean(cond_b + cond_d) - mean(cond_a + cond_c), 3) if (cond_b + cond_d) and (cond_a + cond_c) else float("nan")
    # Interaction: (D - C) - (B - A)
    inter = None
    if cond_a and cond_b and cond_c and cond_d:
        inter = round((md - mc) - (mb - ma), 3)

    lines = [
        "# Phase 4: 2×2 Factorial Analysis",
        "",
        "**Factors:**  Mode (grounded vs adaptive) × Normalisation (off vs on)",
        "",
        "| Condition | Mode | Normalisation | Mean Q | Δ vs A |",
        "|---|---|---|---|---|",
        f"| A — B3 baseline | grounded | off | {ma:.3f} | — |",
        f"| B — Phase 2     | adaptive | off | {mb:.3f} | {mb-ma:+.3f} |",
        f"| C — Phase 3     | grounded | on  | {mc:.3f} | {mc-ma:+.3f} |",
        f"| D — Phase 4     | adaptive | on  | {md:.3f} | {md-ma:+.3f} |",
        "",
        "---",
        "",
        "## Main Effects",
        "",
        f"**Normalisation effect** (C+D vs A+B): {norm_effect:+.3f}",
        f"**Adaptive effect** (B+D vs A+C): {adap_effect:+.3f}",
        f"**Interaction** (D-C) − (B-A): {inter:+.3f}" if inter is not None else "",
        "",
        "### Interpretation",
        "",
    ]

    if inter is not None:
        if abs(inter) < 0.005:
            lines.append(
                "The interaction term is near zero — the two interventions are **additive**. "
                "Normalisation improves Q regardless of mode; adaptive adds its own (small) contribution "
                "independently."
            )
        elif inter > 0:
            lines.append(
                f"The interaction is **positive** ({inter:+.3f}): adaptive tool selection provides "
                "greater benefit when normalisation is active, suggesting the adaptive controller "
                "selects tools whose outputs are more amenable to semantic deduplication."
            )
        else:
            lines.append(
                f"The interaction is **negative** ({inter:+.3f}): the extra tool calls from the "
                "adaptive controller introduce more noise claims than normalisation can absorb, "
                "diluting the normalisation benefit."
            )

    lines += [
        "",
        "---",
        "",
        "## Per-Case Results",
        "",
        "| ID | Q_A (gnd/base) | Q_B (adp/base) | Q_C (gnd/norm) | Q_D (adp/norm) "
        "| ΔB-A | ΔC-A | ΔD-A | Merges(D) |",
        "|---|---|---|---|---|---|---|---|---|",
        *rows,
        "",
        "---",
        "",
        "## Thesis Summary",
        "",
        "Four experimental conditions tested a 2×2 factorial design:",
        "",
        "```",
        "                    Normalisation OFF    Normalisation ON",
        f"  Grounded tools:   Q = {ma:.3f}  (A)       Q = {mc:.3f}  (C)   ΔC-A = {mc-ma:+.3f}",
        f"  Adaptive tools:   Q = {mb:.3f}  (B)       Q = {md:.3f}  (D)   ΔD-A = {md-ma:+.3f}",
        f"",
        f"  Main effect normalisation: {norm_effect:+.3f}",
        f"  Main effect adaptive:      {adap_effect:+.3f}",
        f"  Interaction:               {inter:+.3f}" if inter is not None else "",
        "```",
        "",
        "The experimental arc shows that:",
        "1. Static tool selection (B3) gives a solid baseline (Q≈0.50)",
        "2. Adaptive tool selection alone does not improve Q (bottleneck: claim identity)",
        "3. Semantic normalisation alone reliably improves Q",
        f"4. Combining both {'amplifies' if inter and inter > 0 else 'preserves'} the normalisation benefit",
    ]

    summary_json = {
        "conditions": {
            "A_grounded_base": {"mean_Q": ma, "n": len(cond_a)},
            "B_adaptive_base": {"mean_Q": mb, "n": len(cond_b)},
            "C_grounded_norm": {"mean_Q": mc, "n": len(cond_c)},
            "D_adaptive_norm": {"mean_Q": md, "n": len(cond_d)},
        },
        "main_effect_normalisation": norm_effect,
        "main_effect_adaptive": adap_effect,
        "interaction": inter,
        "cases": case_data,
    }

    return "\n".join(l for l in lines if l is not None), summary_json


def main() -> None:
    SCORING_DIR.mkdir(parents=True, exist_ok=True)
    outputs = load_outputs()
    b3      = load_b3_map()

    if not outputs:
        print("No results in experiments/outputs/")
        return

    report, summary = build_report(outputs, b3)
    OUT_MD.write_text(report, encoding="utf-8")
    OUT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(report)
    print(f"\nWrote {OUT_MD} and {OUT_JSON}")


if __name__ == "__main__":
    main()
