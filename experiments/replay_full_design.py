"""
Replay of the stored raw tool results under the full specified design.

For every case in experiments/outputs/ the stored tool results are rebuilt into an
Evidence State Graph under a 2x2 crossing of

    counting      : source-level  vs  six-family          (Eq. 1)
    normalisation : off           vs  on (bge-base-en-v1.5, tau=0.82)

with the specified design for everything else (pairwise date_birth detector,
compatibility guard, no aggregator rule), and, as the legacy reference, the same
crossing under the configuration of the reported runs (group detector, no guard,
aggregator rule on).  No API calls are made; the embedding model is local.

Outputs: experiments/scoring_v4/replay_full_design.{json,md}

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.replay_full_design
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from statistics import mean, stdev

from experiments.rescore_offline import _load_latest_per_case

OUT_DIR = Path("experiments/scoring_v4")
LEGACY = {"contradiction_mode": "group", "compat_guard": False, "aggregator_rule": True}
SPEC = {"contradiction_mode": "pairwise", "compat_guard": True, "aggregator_rule": False}

# name -> (design cfg, counting rule, family scheme, normalisation on?)
CONFIGS = {
    "spec_source_off": (SPEC, "source", "paper", False),
    "spec_source_on": (SPEC, "source", "paper", True),
    "spec_family_off": (SPEC, "family", "paper", False),
    "spec_family_on": (SPEC, "family", "paper", True),
    "legacy_source_off": (LEGACY, "source", "paper", False),
    "legacy_source_on": (LEGACY, "source", "paper", True),
    "legacy_family_off": (LEGACY, "family", "paper", False),
    "legacy_family_on": (LEGACY, "family", "paper", True),
}


def _tool_results(raw: list[dict]):
    from osint_api.schemas import EvidenceHit, ToolResult

    out = []
    for t in raw:
        hits = [
            EvidenceHit(
                entity=h.get("entity", ""), entity_type=h.get("entity_type", "general"),
                title=h.get("entity", ""), summary=h.get("summary", ""),
                confidence=h.get("confidence", 0.5), source_url=h.get("source_url"),
                timestamp=h.get("timestamp"),
            )
            for h in t.get("hits", [])
        ]
        out.append(ToolResult(source=t["source"], query="", success=t.get("success", True),
                              hits=hits, errors=t.get("errors", [])))
    return out


def _score(raw, cfg, rule, scheme, norm) -> dict:
    from osint_api.services.evidence_graph import EvidenceStateGraph

    g = EvidenceStateGraph.from_tool_results(
        "offline", "query", _tool_results(raw), _skip_normalisation=not norm,
        independence_rule=rule, family_scheme=scheme, **cfg,
    )
    s = g.evidence_gaps()
    st = getattr(g, "_normalisation_stats", {}) or {}
    return {
        "Q": s["sufficiency_score"], "nS": s["supported"], "nU": s["unresolved"],
        "nC": s["contradicted"], "n": s["total_claims"],
        "merged": st.get("merged_total", 0), "groups": st.get("groups_processed", 0),
        "guard_blocked": st.get("guard_blocked", 0),
    }


def _boot_ci(xs, n=5000, seed=0):
    rng = random.Random(seed)
    ms = sorted(mean(rng.choices(xs, k=len(xs))) for _ in range(n))
    return [round(ms[int(0.025 * n)], 4), round(ms[int(0.975 * n)], 4)]


def _paired(a: list[float], b: list[float]) -> dict:
    """Paired comparison a - b: mean difference, bootstrap CI, Wilcoxon, d_z."""
    from scipy.stats import wilcoxon

    d = [x - y for x, y in zip(a, b)]
    out = {"mean_diff": round(mean(d), 4), "ci": _boot_ci(d),
           "n_nonzero": sum(1 for x in d if abs(x) > 1e-12)}
    sd = stdev(d) if len(d) > 1 else 0.0
    out["d_z"] = round(mean(d) / sd, 3) if sd else 0.0
    if out["n_nonzero"] == 0:
        out["W"], out["p"] = None, 1.0
    else:
        w = wilcoxon(a, b)
        out["W"], out["p"] = float(w.statistic), float(w.pvalue)
    return out


def run() -> None:
    cases = [d for d in _load_latest_per_case() if d.get("raw_tool_results")]
    cases.sort(key=lambda x: x["case_id"])
    rows = []
    for d in cases:
        r = {"case_id": d["case_id"], "target_type": d.get("target_type", "")}
        for name, (cfg, rule, scheme, norm) in CONFIGS.items():
            r[name] = _score(d["raw_tool_results"], cfg, rule, scheme, norm)
        rows.append(r)
        print(d["case_id"], {k: round(r[k]["Q"], 3) for k in CONFIGS}, flush=True)

    def col(name, key):
        return [r[name][key] for r in rows]

    summary = {"n_cases": len(rows), "configs": {}}
    for name in CONFIGS:
        summary["configs"][name] = {
            "mean_Q": round(mean(col(name, "Q")), 4), "mean_nS": round(mean(col(name, "nS")), 3),
            "total_nS": sum(col(name, "nS")), "mean_nC": round(mean(col(name, "nC")), 3),
            "mean_claims": round(mean(col(name, "n")), 1),
            "total_merged": sum(col(name, "merged")), "total_guard_blocked": sum(col(name, "guard_blocked")),
            "cases_with_groups": sum(1 for x in col(name, "groups") if x),
        }

    def q(name): return col(name, "Q")

    tests = {}
    for design in ("spec", "legacy"):
        tests[f"{design}: normalisation effect, source counting"] = _paired(q(f"{design}_source_on"), q(f"{design}_source_off"))
        tests[f"{design}: normalisation effect, family counting"] = _paired(q(f"{design}_family_on"), q(f"{design}_family_off"))
        tests[f"{design}: counting effect, normalisation off"] = _paired(q(f"{design}_family_off"), q(f"{design}_source_off"))
        tests[f"{design}: counting effect, normalisation on"] = _paired(q(f"{design}_family_on"), q(f"{design}_source_on"))
        # interaction: (norm gain under family) - (norm gain under source), per case
        gf = [x - y for x, y in zip(q(f"{design}_family_on"), q(f"{design}_family_off"))]
        gs = [x - y for x, y in zip(q(f"{design}_source_on"), q(f"{design}_source_off"))]
        tests[f"{design}: counting x normalisation interaction"] = _paired(gf, gs)
    tests["design effect: spec vs legacy (source, off)"] = _paired(q("spec_source_off"), q("legacy_source_off"))
    tests["design effect: spec vs legacy (family, on)"] = _paired(q("spec_family_on"), q("legacy_family_on"))
    k = len(tests)
    for t in tests.values():
        t["p_bonferroni"] = min(1.0, t["p"] * k)
    summary["tests"] = tests
    summary["n_tests_bonferroni"] = k

    # normalisation promotions: claims that became SUPPORTED because of merging
    summary["promotion_by_norm_family_spec"] = {
        "total_nS_off": sum(col("spec_family_off", "nS")), "total_nS_on": sum(col("spec_family_on", "nS"))}

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "replay_full_design.json").write_text(
        json.dumps({"summary": summary, "rows": rows}, indent=2), encoding="utf-8")

    L = ["# Replay of stored evidence under the full design", "",
         f"Cases: {len(rows)}.  Bonferroni over {k} tests.", "",
         "| Config | mean Q | mean nS | total nS | mean nC | merged | guard-blocked |", "|---|---|---|---|---|---|---|"]
    for name, c in summary["configs"].items():
        L.append(f"| {name} | {c['mean_Q']:.4f} | {c['mean_nS']:.3f} | {c['total_nS']} | {c['mean_nC']:.3f} "
                 f"| {c['total_merged']} | {c['total_guard_blocked']} |")
    L += ["", "| Test (on Q) | mean diff | 95% CI | W | p | p Bonf. | d_z |", "|---|---|---|---|---|---|---|"]
    for n, t in tests.items():
        L.append(f"| {n} | {t['mean_diff']:+.4f} | [{t['ci'][0]:+.4f}, {t['ci'][1]:+.4f}] | {t['W']} "
                 f"| {t['p']:.2e} | {t['p_bonferroni']:.2e} | {t['d_z']} |")
    (OUT_DIR / "replay_full_design.md").write_text("\n".join(L), encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    run()
