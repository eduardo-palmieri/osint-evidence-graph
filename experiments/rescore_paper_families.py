"""
Offline re-score of the stored evidence under the paper's six-family scheme
(wiki, news, scan, breach, data_broker, other) -- replaces Table 13.

Three scorings per case, all from experiments/outputs/ (no API calls, no
embedding model; normalisation is skipped, as in rescore_offline.py):

  family6_legacy : family rule, six families, legacy detector/aggregator rule
  source_legacy  : source rule (as in the reported batch runs)
  family6_spec   : family rule, six families, pairwise detector, no aggregator rule
                   (the specified design, without normalisation)
  family_fine    : family rule, the code's finer family map (previous Table 13)

Writes to experiments/scoring_v3/ and never touches scoring_v2/.

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.rescore_paper_families
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from statistics import mean, stdev

from experiments.rescore_offline import _load_latest_per_case

OUT_DIR = Path("experiments/scoring_v3")
LEGACY = {"contradiction_mode": "group", "compat_guard": False, "aggregator_rule": True}
SPEC = {"contradiction_mode": "pairwise", "compat_guard": True, "aggregator_rule": False}


def _score(raw: list[dict], rule: str, scheme: str, cfg: dict) -> dict:
    from osint_api.schemas import EvidenceHit, ToolResult
    from osint_api.services.evidence_graph import EvidenceStateGraph

    trs = []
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
        trs.append(ToolResult(source=t["source"], query="", success=t.get("success", True),
                              hits=hits, errors=t.get("errors", [])))
    g = EvidenceStateGraph.from_tool_results(
        "offline", "query", trs, _skip_normalisation=True,
        independence_rule=rule, family_scheme=scheme, **cfg,
    )
    return g.evidence_gaps()


def _boot_ci(xs: list[float], n: int = 5000, seed: int = 0) -> tuple[float, float]:
    rng = random.Random(seed)
    ms = sorted(mean(rng.choices(xs, k=len(xs))) for _ in range(n))
    return round(ms[int(0.025 * n)], 4), round(ms[int(0.975 * n)], 4)


def run() -> None:
    from scipy.stats import wilcoxon

    cases = [d for d in _load_latest_per_case() if d.get("raw_tool_results")]
    rows = []
    for d in sorted(cases, key=lambda x: x["case_id"]):
        raw = d["raw_tool_results"]
        a = _score(raw, "family", "paper", LEGACY)
        b = _score(raw, "source", "paper", LEGACY)
        c = _score(raw, "family", "paper", SPEC)
        f = _score(raw, "family", "fine", LEGACY)
        rows.append({
            "case_id": d["case_id"], "target_type": d.get("target_type", ""),
            "Q_family6": a["sufficiency_score"], "Q_source": b["sufficiency_score"],
            "Q_family6_spec": c["sufficiency_score"], "Q_family_fine": f["sufficiency_score"],
            "nS_family6": a["supported"], "nS_source": b["supported"],
            "nS_family6_spec": c["supported"], "nS_family_fine": f["supported"],
            "nC_legacy": a["contradicted"], "nC_spec": c["contradicted"],
            "total_claims": a["total_claims"],
        })

    def col(k): return [r[k] for r in rows]

    qa, qb = col("Q_family6"), col("Q_source")
    diff = [x - y for x, y in zip(qa, qb)]
    nsa, nsb = col("nS_family6"), col("nS_source")
    nsd = [x - y for x, y in zip(nsa, nsb)]
    wq = wilcoxon(qa, qb)
    wn = wilcoxon(nsa, nsb)
    summary = {
        "n_cases": len(rows),
        "mean_Q_family6": round(mean(qa), 4), "sd_Q_family6": round(stdev(qa), 4),
        "ci_Q_family6": _boot_ci(qa),
        "mean_Q_source": round(mean(qb), 4), "sd_Q_source": round(stdev(qb), 4),
        "ci_Q_source": _boot_ci(qb),
        "mean_nS_family6": round(mean(nsa), 2), "mean_nS_source": round(mean(nsb), 2),
        "nS_drop_pct": round(100 * (mean(nsb) - mean(nsa)) / mean(nsb), 1),
        "Q_wilcoxon_W": float(wq.statistic), "Q_wilcoxon_p": float(wq.pvalue),
        "Q_dz": round(mean(diff) / stdev(diff), 3) if stdev(diff) else 0.0,
        "nS_wilcoxon_W": float(wn.statistic), "nS_wilcoxon_p": float(wn.pvalue),
        "nS_dz": round(mean(nsd) / stdev(nsd), 3) if stdev(nsd) else 0.0,
        "mean_Q_family_fine": round(mean(col("Q_family_fine")), 4),
        "mean_nS_family_fine": round(mean(col("nS_family_fine")), 2),
        "total_nS_source": sum(col("nS_source")),
        "total_nS_family6": sum(col("nS_family6")),
        "total_nS_family_fine": sum(col("nS_family_fine")),
        "nS_drop_pct_fine": round(
            100 * (sum(col("nS_source")) - sum(col("nS_family_fine"))) / sum(col("nS_source")), 1),
        "mean_Q_family6_spec": round(mean(col("Q_family6_spec")), 4),
        "mean_nS_family6_spec": round(mean(col("nS_family6_spec")), 2),
        "mean_nC_legacy": round(mean(col("nC_legacy")), 2),
        "mean_nC_spec": round(mean(col("nC_spec")), 2),
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "rescore_paper_families.json").write_text(
        json.dumps({"summary": summary, "rows": rows}, indent=2), encoding="utf-8")
    lines = ["# Offline re-score, six-family scheme", "", json.dumps(summary, indent=2), "",
             "| Case | Type | Q fam6 | Q source | Q fam6 spec | Q fine | nS fam6 | nS src | nC leg | nC spec |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['case_id']} | {r['target_type']} | {r['Q_family6']:.3f} | {r['Q_source']:.3f} "
                     f"| {r['Q_family6_spec']:.3f} | {r['Q_family_fine']:.3f} | {r['nS_family6']} "
                     f"| {r['nS_source']} | {r['nC_legacy']} | {r['nC_spec']} |")
    (OUT_DIR / "rescore_paper_families.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    run()
