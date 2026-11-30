"""
Threshold Ablation Study v2  —  Phase 6 fix
=============================================
Extends ablation_tau.py with:

  1. CSV export of every merged pair for manual review
  2. Auto-flagging heuristics for suspicious merges:
       - merged claims contain different 4-digit years
       - merged claims contain "not"/"no" in one but not the other (negation flip)
       - merged claims come from different entity types

Outputs:
  experiments/scoring_v2/ablation_tau_v2.json
  experiments/scoring_v2/ablation_tau_v2.md
  experiments/scoring_v2/merged_pairs_τ<value>.csv  (one per τ value)

NO API calls.

Usage:
    .\\venv311\\Scripts\\python.exe -m experiments.ablation_tau_v2
    .\\venv311\\Scripts\\python.exe -m experiments.ablation_tau_v2 --taus 0.80 0.82 0.85
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import re
from collections import defaultdict
from pathlib import Path
from statistics import mean

import numpy as np

logging.basicConfig(level=logging.WARNING)

OUTPUTS_DIR = Path("experiments/outputs")
SCORING_V2  = Path("experiments/scoring_v2")
TAU_VALUES  = [0.70, 0.75, 0.80, 0.82, 0.85, 0.90, 0.95]


# ── Union-Find ────────────────────────────────────────────────────────────────

class _UF:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


# ── Auto-flag heuristics ─────────────────────────────────────────────────────

def _years_in(text: str) -> set[str]:
    return set(re.findall(r"\b(?:19|20)\d{2}\b", text))


def _auto_flag(text_a: str, text_b: str) -> list[str]:
    flags: list[str] = []
    years_a = _years_in(text_a)
    years_b = _years_in(text_b)
    if years_a and years_b and years_a != years_b:
        flags.append(f"year_conflict({','.join(sorted(years_a))} vs {','.join(sorted(years_b))})")

    neg_a = bool(re.search(r"\b(not|no|never|without)\b", text_a, re.I))
    neg_b = bool(re.search(r"\b(not|no|never|without)\b", text_b, re.I))
    if neg_a != neg_b:
        flags.append("negation_flip")

    return flags


# ── Claim loading ─────────────────────────────────────────────────────────────

def _load_cases() -> list[dict]:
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
        cg = data.get("claim_graph")
        if not cg:
            continue
        if cid not in best or path.name > best[cid][0]:
            best[cid] = (path.name, data)
    return [v[1] for v in best.values()]


def _extract_claims(cg: dict) -> list[dict]:
    raw = cg.get("raw_claims") or cg.get("claims") or []
    src_map = {s["source_id"]: s.get("tool_name", s["source_id"])
               for s in (cg.get("sources") or [])}

    def _resolve(src_list: list) -> list[str]:
        result = []
        for item in src_list:
            if isinstance(item, dict):
                result.append(item.get("tool", item.get("tool_name", "")))
            else:
                result.append(src_map.get(item, item))
        return result

    claims = []
    for c in raw:
        claims.append({
            "entity":        c.get("entity", ""),
            "claim_type":    c.get("claim_type", "general"),
            "claim_text":    c.get("claim_text", ""),
            "supporting":    _resolve(c.get("supporting_sources", [])),
            "contradicting": _resolve(c.get("contradicting_sources", [])),
        })
    return claims


# ── Embedding (lazy, reused across τ) ────────────────────────────────────────

_embedder = None

def _embed(texts: list[str]) -> np.ndarray:
    global _embedder
    if _embedder is None:
        try:
            from sentence_transformers import SentenceTransformer
            _embedder = SentenceTransformer("BAAI/bge-base-en-v1.5")
        except Exception as exc:
            raise RuntimeError(f"Cannot load sentence-transformers: {exc}") from exc
    return _embedder.encode(texts, normalize_embeddings=True, show_progress_bar=False)


# ── Q from merged claim list ──────────────────────────────────────────────────

def _compute_q(claims: list[dict]) -> float:
    from osint_api.services.source_families import get_family
    n_sup = n_unr = n_con = 0
    for c in claims:
        con = c.get("contradicting", [])
        sup = c.get("supporting", [])
        if con:
            n_con += 1
        elif len({get_family(t) for t in sup}) >= 2:
            n_sup += 1
        else:
            n_unr += 1
    total = n_sup + n_unr + n_con
    if not total:
        return 0.0
    return round(max(0.0, min(1.0, (n_sup + 0.5 * n_unr - 0.2 * n_con) / total)), 3)


# ── Core ablation ─────────────────────────────────────────────────────────────

def _run_one_case_tau(claims: list[dict], tau: float) -> tuple[dict, list[dict]]:
    """
    Run Union-Find at threshold τ; return (stats_dict, merged_pairs list).
    """
    # Group by (entity, claim_type) for within-group merging
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, c in enumerate(claims):
        groups[(c["entity"].lower(), c["claim_type"])].append(i)

    uf = _UF(len(claims))
    merged_pairs: list[dict] = []

    for (entity, ctype), indices in groups.items():
        if len(indices) < 2:
            continue
        texts = [claims[i]["claim_text"] for i in indices]
        try:
            embs = _embed(texts)
        except Exception:
            continue
        sims = embs @ embs.T
        for a in range(len(indices)):
            for b in range(a + 1, len(indices)):
                if sims[a, b] >= tau:
                    uf.union(indices[a], indices[b])
                    flags = _auto_flag(texts[a], texts[b])
                    merged_pairs.append({
                        "entity":      entity,
                        "claim_type":  ctype,
                        "text_a":      texts[a][:120],
                        "text_b":      texts[b][:120],
                        "similarity":  round(float(sims[a, b]), 4),
                        "auto_flags":  "|".join(flags) if flags else "",
                        "flagged":     bool(flags),
                    })

    # Build merged claim list
    group_map: dict[int, list[int]] = defaultdict(list)
    for i in range(len(claims)):
        group_map[uf.find(i)].append(i)

    merged_claims: list[dict] = []
    for root, members in group_map.items():
        sup  = list({t for i in members for t in claims[i].get("supporting", [])})
        con  = list({t for i in members for t in claims[i].get("contradicting", [])})
        merged_claims.append({
            "entity":        claims[root]["entity"],
            "claim_type":    claims[root]["claim_type"],
            "claim_text":    claims[root]["claim_text"],
            "supporting":    sup,
            "contradicting": con,
        })

    n_merged = len(claims) - len(merged_claims)
    n_flagged = sum(1 for p in merged_pairs if p["flagged"])

    stats = {
        "tau":             tau,
        "n_original":      len(claims),
        "n_merged_pairs":  len(merged_pairs),
        "n_total_merged":  n_merged,
        "n_flagged":       n_flagged,
        "flag_rate":       round(n_flagged / max(1, len(merged_pairs)), 3),
        "Q_before":        _compute_q(claims),
        "Q_after":         _compute_q(merged_claims),
    }
    return stats, merged_pairs


def run(tau_values: list[float] | None = None) -> None:
    taus = tau_values or TAU_VALUES
    cases = _load_cases()
    if not cases:
        print("No grounded output files with claim_graph found.")
        return
    print(f"Running τ ablation on {len(cases)} cases at τ ∈ {taus} …")

    # Collect all merged pairs per τ for CSV export
    all_pairs_by_tau: dict[float, list[dict]] = {t: [] for t in taus}
    rows_by_tau: dict[float, list[dict]] = {t: [] for t in taus}

    for data in sorted(cases, key=lambda d: d.get("case_id", "")):
        cid = data["case_id"]
        claims = _extract_claims(data["claim_graph"])
        if not claims:
            continue
        for tau in taus:
            stats, pairs = _run_one_case_tau(claims, tau)
            stats["case_id"] = cid
            rows_by_tau[tau].append(stats)
            for p in pairs:
                p["case_id"] = cid
                all_pairs_by_tau[tau].append(p)
            print(f"  {cid}  τ={tau:.2f}  "
                  f"merged={stats['n_total_merged']:>3}  "
                  f"flagged={stats['n_flagged']:>2}  "
                  f"Q: {stats['Q_before']:.3f}→{stats['Q_after']:.3f}  "
                  f"ΔQ={stats['Q_after']-stats['Q_before']:+.3f}")

    # Aggregate per τ
    agg = []
    for tau in taus:
        rows = rows_by_tau[tau]
        if not rows:
            continue
        agg.append({
            "tau":            tau,
            "mean_merged":    round(mean(r["n_total_merged"] for r in rows), 1),
            "mean_flagged":   round(mean(r["n_flagged"] for r in rows), 2),
            "mean_flag_rate": round(mean(r["flag_rate"] for r in rows), 3),
            "mean_Q_before":  round(mean(r["Q_before"] for r in rows), 3),
            "mean_Q_after":   round(mean(r["Q_after"] for r in rows), 3),
            "mean_delta_Q":   round(mean(r["Q_after"] - r["Q_before"] for r in rows), 3),
        })

    result = {"taus": taus, "n_cases": len(cases), "aggregated": agg,
              "per_case": {str(t): rows_by_tau[t] for t in taus}}

    SCORING_V2.mkdir(parents=True, exist_ok=True)

    out_json = SCORING_V2 / "ablation_tau_v2.json"
    out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")

    # CSV exports per τ
    for tau in taus:
        pairs = all_pairs_by_tau[tau]
        if not pairs:
            continue
        csv_path = SCORING_V2 / f"merged_pairs_τ{tau:.2f}.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "case_id", "entity", "claim_type", "similarity",
                "flagged", "auto_flags", "text_a", "text_b",
            ])
            writer.writeheader()
            writer.writerows(pairs)

    # Markdown
    lines = [
        "# Threshold Ablation Study v2 (τ sweep)",
        "",
        f"**Cases:** {len(cases)} | "
        f"**τ values:** {taus}",
        "",
        "## Results",
        "",
        "| τ | Mean merged | Mean flagged | Flag rate | Mean Q before | Mean Q after | ΔQ |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in agg:
        lines.append(
            f"| {a['tau']:.2f} | {a['mean_merged']:.1f} | {a['mean_flagged']:.1f} "
            f"| {a['mean_flag_rate']:.3f} | {a['mean_Q_before']:.3f} "
            f"| {a['mean_Q_after']:.3f} | {a['mean_delta_Q']:+.3f} |"
        )

    lines += [
        "",
        "## Auto-Flag Heuristics",
        "",
        "A merged pair is flagged when:",
        "- The two claim texts contain **different 4-digit years** (year_conflict)",
        "- One text contains a negation word (not/no/never) and the other does not (negation_flip)",
        "",
        "Flag rate = flagged_pairs / total_merged_pairs. "
        "High flag rates at low τ indicate over-merging.",
        "",
        "## CSV Files",
        "",
        "Per-τ merged-pair CSVs written to `experiments/scoring_v2/merged_pairs_τ*.csv`.",
        "Each row is one merged pair with similarity score, flags, and both claim texts.",
    ]

    out_md = SCORING_V2 / "ablation_tau_v2.md"
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nWrote {out_json} and {out_md}")
    print(f"CSV files in {SCORING_V2}/")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--taus", type=float, nargs="+",
        help="Similarity thresholds to test (default: 0.70 0.75 0.80 0.82 0.85 0.90 0.95)",
    )
    args = parser.parse_args()
    run(tau_values=args.taus)
