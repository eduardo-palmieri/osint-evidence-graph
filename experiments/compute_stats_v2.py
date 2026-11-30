"""
Statistical Analysis v2  —  Phase 6 fix
=========================================
Reads rescore_offline.json (produced by rescore_offline.py) and computes:

  1. Mean ± SD for Q under family rule and source rule
  2. Bootstrap 95% CI (5 000 resamples, percentile method)
  3. Wilcoxon signed-rank test (exact p-value via scipy) with effect size dz
  4. Bonferroni correction (α = 0.01) for the family of comparisons

Outputs:
  experiments/scoring_v2/stats_v2.json
  experiments/scoring_v2/stats_v2.md   (ready to paste into paper §5.1)

NO API calls.

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.compute_stats_v2

Requires: scipy (already in requirements.txt)
"""
from __future__ import annotations

import json
import logging
import random
from pathlib import Path
from statistics import mean, stdev
from typing import Any

logging.basicConfig(level=logging.WARNING)
logger = logging.getLogger(__name__)

SCORING_V2 = Path("experiments/scoring_v2")
N_BOOT     = 5_000
ALPHA      = 0.05
BONFERRONI_N_COMPARISONS = 3   # family / source / normalisation_on / normalisation_off


def _bootstrap_ci(values: list[float], n: int = N_BOOT, alpha: float = ALPHA) -> tuple[float, float]:
    rng = random.Random(42)
    boot_means = [
        mean(rng.choices(values, k=len(values)))
        for _ in range(n)
    ]
    boot_means.sort()
    lo = boot_means[int(alpha / 2 * n)]
    hi = boot_means[int((1 - alpha / 2) * n)]
    return round(lo, 4), round(hi, 4)


def _wilcoxon(x: list[float], y: list[float]) -> dict[str, Any]:
    """Wilcoxon signed-rank test for paired samples."""
    try:
        from scipy.stats import wilcoxon as _w
        stat, p = _w(x, y, alternative="two-sided", zero_method="wilcox")
        p_exact = float(p)
    except ImportError:
        stat, p_exact = float("nan"), float("nan")

    diffs = [a - b for a, b in zip(x, y)]
    n = len(diffs)
    mu = mean(diffs)
    sd = stdev(diffs) if n > 1 else 0.0
    dz = round(mu / sd, 4) if sd > 0 else 0.0
    return {
        "statistic": round(float(stat), 4),
        "p_value":   round(p_exact, 6),
        "p_bonferroni": round(min(1.0, p_exact * BONFERRONI_N_COMPARISONS), 6),
        "significant_alpha_01": p_exact < (ALPHA / BONFERRONI_N_COMPARISONS),
        "dz":        dz,
        "n":         n,
    }


def _stats_block(values: list[float], label: str) -> dict[str, Any]:
    ci_lo, ci_hi = _bootstrap_ci(values)
    return {
        "label":  label,
        "n":      len(values),
        "mean":   round(mean(values), 4),
        "sd":     round(stdev(values), 4) if len(values) > 1 else 0.0,
        "ci_lo":  ci_lo,
        "ci_hi":  ci_hi,
    }


def run() -> None:
    rescore_path = SCORING_V2 / "rescore_offline.json"
    if not rescore_path.exists():
        print(f"rescore_offline.json not found — run rescore_offline.py first.")
        return

    data = json.loads(rescore_path.read_text(encoding="utf-8"))
    rows = data.get("rows", [])
    if not rows:
        print("No rows in rescore_offline.json.")
        return

    q_family = [r["Q_family"] for r in rows]
    q_source = [r["Q_source"] for r in rows]
    ns_family = [float(r["nS_family"]) for r in rows]
    ns_source = [float(r["nS_source"]) for r in rows]

    stats_q_family = _stats_block(q_family, "Q_family_rule")
    stats_q_source = _stats_block(q_source, "Q_source_rule")
    wilcox_q       = _wilcoxon(q_family, q_source)
    wilcox_ns      = _wilcoxon(ns_family, ns_source)

    result: dict[str, Any] = {
        "n_cases":           len(rows),
        "bootstrap_n":       N_BOOT,
        "alpha":             ALPHA,
        "bonferroni_k":      BONFERRONI_N_COMPARISONS,
        "Q_family_rule":     stats_q_family,
        "Q_source_rule":     stats_q_source,
        "wilcoxon_Q":        wilcox_q,
        "wilcoxon_nS":       wilcox_ns,
    }

    SCORING_V2.mkdir(parents=True, exist_ok=True)
    out_json = SCORING_V2 / "stats_v2.json"
    out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")

    # Markdown for paper §5.1
    w = wilcox_q
    sig_marker = "\\*" if w["significant_alpha_01"] else "n.s."
    lines = [
        "# Statistical Analysis v2",
        "",
        f"N = {len(rows)} cases | Bootstrap resamples = {N_BOOT:,} | "
        f"α = {ALPHA} (Bonferroni k = {BONFERRONI_N_COMPARISONS})",
        "",
        "## Q Score: Family Rule vs Source Rule",
        "",
        "| | Family rule | Source rule |",
        "|---|---|---|",
        f"| Mean Q | {stats_q_family['mean']:.4f} | {stats_q_source['mean']:.4f} |",
        f"| SD | {stats_q_family['sd']:.4f} | {stats_q_source['sd']:.4f} |",
        f"| 95% CI | [{stats_q_family['ci_lo']:.4f}, {stats_q_family['ci_hi']:.4f}] "
        f"| [{stats_q_source['ci_lo']:.4f}, {stats_q_source['ci_hi']:.4f}] |",
        "",
        f"**Wilcoxon signed-rank test** (Q family vs source): "
        f"W = {w['statistic']:.1f}, p = {w['p_value']:.4f} "
        f"(Bonferroni-corrected p = {w['p_bonferroni']:.4f}) {sig_marker}, "
        f"dz = {w['dz']:.3f}",
        "",
        "## nS (SUPPORTED claims): Family Rule vs Source Rule",
        "",
        f"| | Family rule | Source rule |",
        "|---|---|---|",
        f"| Mean nS | {mean(ns_family):.1f} | {mean(ns_source):.1f} |",
        f"| Wilcoxon p | {wilcox_ns['p_value']:.4f} | — |",
        f"| dz | {wilcox_ns['dz']:.3f} | — |",
    ]

    out_md = SCORING_V2 / "stats_v2.md"
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\nWrote {out_json} and {out_md}")


if __name__ == "__main__":
    run()
