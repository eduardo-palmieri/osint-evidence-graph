"""
Sensitivity of Q to its status weights (supported=1, unresolved=w_U, contradicted=w_C,
unsupported=0), computed from the per-case status counts stored by
experiments/replay_full_design.py.  Reports, for each weight setting, (i) the rank
correlation of case scores with the default weights and (ii) whether the main
treatment effects keep their sign and significance.

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.q_weight_sensitivity
"""
from __future__ import annotations

import itertools
import json
from pathlib import Path
from statistics import mean

from scipy.stats import spearmanr, wilcoxon

IN = Path("experiments/scoring_v4/replay_full_design.json")
OUT = Path("experiments/scoring_v4")
DEFAULT = (0.5, -0.2)


def q(c: dict, wu: float, wc: float) -> float:
    return max(0.0, (c["nS"] + wu * c["nU"] + wc * c["nC"]) / c["n"]) if c["n"] else 0.0


def effect(rows, a, b, wu, wc):
    xs = [q(r[a], wu, wc) for r in rows]
    ys = [q(r[b], wu, wc) for r in rows]
    d = [x - y for x, y in zip(xs, ys)]
    nz = sum(1 for v in d if abs(v) > 1e-12)
    p = float(wilcoxon(xs, ys).pvalue) if nz else 1.0
    return round(mean(d), 4), p


def run() -> None:
    rows = json.loads(IN.read_text(encoding="utf-8"))["rows"]
    grid = list(itertools.product([0.25, 0.5, 0.75], [-0.1, -0.2, -0.5, -1.0]))
    final = "spec_family_on"
    out = []
    for wu, wc in grid:
        base = [q(r[final], *DEFAULT) for r in rows]
        cur = [q(r[final], wu, wc) for r in rows]
        rho = float(spearmanr(base, cur).statistic)
        fam, pf = effect(rows, "spec_family_off", "spec_source_off", wu, wc)
        nrm, pn = effect(rows, "spec_family_on", "spec_family_off", wu, wc)
        nrm_s, pns = effect(rows, "spec_source_on", "spec_source_off", wu, wc)
        out.append({"w_U": wu, "w_C": wc, "spearman_vs_default": round(rho, 3),
                    "counting_effect": fam, "counting_p": pf,
                    "norm_effect_family": nrm, "norm_p_family": pn,
                    "norm_effect_source": nrm_s, "norm_p_source": pns})
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "q_weight_sensitivity.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    L = ["# Q weight sensitivity (specified design)", "",
         "| w_U | w_C | Spearman vs default | counting effect (p) | norm effect, family (p) | norm effect, source (p) |",
         "|---|---|---|---|---|---|"]
    for o in out:
        L.append(f"| {o['w_U']} | {o['w_C']} | {o['spearman_vs_default']} | {o['counting_effect']:+.4f} ({o['counting_p']:.1e}) "
                 f"| {o['norm_effect_family']:+.4f} ({o['norm_p_family']:.1e}) | {o['norm_effect_source']:+.4f} ({o['norm_p_source']:.1e}) |")
    (OUT / "q_weight_sensitivity.md").write_text("\n".join(L), encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    run()
