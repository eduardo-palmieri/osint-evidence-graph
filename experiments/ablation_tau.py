"""
Phase 5 — Threshold Ablation Study
=====================================
Sweeps similarity threshold τ ∈ {0.70, 0.75, 0.80, 0.82, 0.85, 0.90, 0.95}
over stored claim_graph data from the Phase 5 mini-batch run.

No new API calls are made. The ablation works directly on stored claim texts
and source lists from the `claim_graph` field saved in each output JSON.

For each (case, τ):
  1. Load claim texts and source metadata from the stored claim_graph.
  2. Embed all claims per (entity, claim_type) group.
  3. Run Union-Find at the given τ.
  4. Compute Q from the resulting merged claim set.
  5. Count false-merge proxies.

False-merge proxy:
  A merged node is flagged when the same tool_name appears in BOTH
  supporting_sources and contradicting_sources after the merge —
  suggesting two distinct facts (one supported, one contradicted by
  the same tool) were incorrectly fused.

Outputs:
  experiments/scoring/ablation_tau.md
  experiments/scoring/ablation_tau.json

Usage:
    # First run a mini-batch with claim_graph enabled (5 representative cases):
    .\\venv311\\Scripts\\python.exe -m experiments.batch_investigate --case-ids P01 P11 I02 Q01 O02 --mode grounded

    # Then run the ablation:
    .\\venv311\\Scripts\\python.exe -m experiments.ablation_tau

    # Or sweep specific thresholds:
    .\\venv311\\Scripts\\python.exe -m experiments.ablation_tau --taus 0.80 0.82 0.85
"""
from __future__ import annotations

import argparse
import json
import logging
from collections import defaultdict
from pathlib import Path
from statistics import mean

import numpy as np

logging.basicConfig(level=logging.WARNING)

OUTPUTS_DIR = Path("experiments/outputs")
SCORING_DIR = Path("experiments/scoring")
DEFAULT_TAUS = [0.70, 0.75, 0.80, 0.82, 0.85, 0.90, 0.95]


# ── Union-Find (copied locally to avoid circular imports) ─────────────────────

class _UF:
    def __init__(self, n):
        self._p = list(range(n)); self._r = [0] * n
    def find(self, x):
        while self._p[x] != x: self._p[x] = self._p[self._p[x]]; x = self._p[x]
        return x
    def union(self, x, y):
        rx, ry = self.find(x), self.find(y)
        if rx == ry: return
        if self._r[rx] < self._r[ry]: rx, ry = ry, rx
        self._p[ry] = rx
        if self._r[rx] == self._r[ry]: self._r[rx] += 1
    def clusters(self, n):
        g = defaultdict(list)
        for i in range(n): g[self.find(i)].append(i)
        return dict(g)


# ── Load files with claim_graph ───────────────────────────────────────────────

def _load_ablation_files() -> list[dict]:
    """
    Return latest grounded files that have a claim_graph with raw_claims.
    raw_claims is the pre-normalisation snapshot needed for τ sweep.
    """
    best: dict[str, tuple[str, dict]] = {}
    for path in sorted(OUTPUTS_DIR.glob("*.json")):
        if path.name.startswith("batch_run_summary"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        cid  = data.get("case_id")
        mode = data.get("mode", "grounded")
        if not cid or mode != "grounded":
            continue
        cg = data.get("claim_graph") or {}
        if not cg.get("raw_claims"):
            continue  # need pre-normalisation snapshot
        if cid not in best or path.name > best[cid][0]:
            best[cid] = (path.name, data)
    return [v[1] for v in best.values()]


# ── Re-normalise at a given τ from stored claims ──────────────────────────────

def _run_at_tau(claim_graph: dict, tau: float, embedder) -> tuple[float, int, int]:  # noqa: D103
    """
    Re-normalise stored claims at threshold τ.
    Returns (Q, total_merges, false_merge_proxy_count).
    """
    # Use raw_claims (pre-normalisation snapshot) for the sweep
    raw_claims = claim_graph.get("raw_claims") or claim_graph.get("claims", [])
    if not raw_claims:
        return 0.0, 0, 0

    # Build source_id → tool_name map from claim_graph sources list
    src_to_tool: dict[str, str] = {}
    for s in (claim_graph.get("sources") or []):
        src_to_tool[s["source_id"]] = s.get("tool_name", s["source_id"])

    def _tools(source_list: list) -> list[str]:
        """Convert a list of source IDs or {tool:...} dicts to tool names."""
        result = []
        for item in source_list:
            if isinstance(item, dict):
                result.append(item.get("tool", item.get("tool_name", str(item))))
            else:
                result.append(src_to_tool.get(item, item))
        return result

    # Rebuild lightweight claim dicts keyed by claim_id
    claims: dict[str, dict] = {}
    for c in raw_claims:
        claims[c["claim_id"]] = {
            "entity":        c["entity"].lower(),
            "claim_type":    c["claim_type"],
            "claim_text":    c["claim_text"],
            "supporting":    _tools(c.get("supporting_sources", [])),
            "contradicting": _tools(c.get("contradicting_sources", [])),
        }

    # Group by (entity, claim_type)
    groups: dict[tuple, list[str]] = defaultdict(list)
    for cid, c in claims.items():
        groups[(c["entity"], c["claim_type"])].append(cid)

    total_merges = 0
    false_merges = 0

    for (entity, ctype), cids in groups.items():
        if len(cids) < 2:
            continue
        texts = [claims[cid]["claim_text"] for cid in cids]
        try:
            vecs = np.array(embedder.embed_documents(texts), dtype=np.float32)
        except Exception:
            continue
        sim = vecs @ vecs.T
        uf = _UF(len(cids))
        for i in range(len(cids)):
            for j in range(i + 1, len(cids)):
                if float(sim[i, j]) >= tau:
                    uf.union(i, j)

        for root, members in uf.clusters(len(cids)).items():
            if len(members) < 2:
                continue
            canonical_idx = max(members, key=lambda i: len(texts[i]))
            canonical_id  = cids[canonical_idx]
            canon = claims[canonical_id]

            for idx in members:
                if idx == canonical_idx:
                    continue
                dup = claims[cids[idx]]
                canon["supporting"]   = list(set(canon["supporting"])   | set(dup["supporting"]))
                canon["contradicting"] = list(set(canon["contradicting"]) | set(dup["contradicting"]))
                del claims[cids[idx]]
                total_merges += 1

            # False-merge proxy: same tool on both sides of canonical node
            overlap = set(canon["supporting"]) & set(canon["contradicting"])
            if overlap:
                false_merges += 1

    # Compute Q from merged claims
    supported = contradicted = unresolved = 0
    for c in claims.values():
        sup_count = len(set(c["supporting"]))
        con_count = len(set(c["contradicting"]))
        if con_count > 0:
            contradicted += 1
        elif sup_count >= 2:
            supported += 1
        else:
            unresolved += 1

    total = supported + contradicted + unresolved
    if total == 0:
        return 0.0, total_merges, false_merges

    q = max(0.0, (supported * 1.0 + unresolved * 0.5 - contradicted * 0.2) / total)
    return round(min(q, 1.0), 3), total_merges, false_merges


# ── Main ablation loop ────────────────────────────────────────────────────────

def run_ablation(taus: list[float]) -> dict[float, list[dict]]:
    files = _load_ablation_files()
    if not files:
        print(
            "No grounded files with claim_graph found.\n"
            "Run a mini-batch first:\n"
            "  .\\venv311\\Scripts\\python.exe -m experiments.batch_investigate "
            "--case-ids P01 P11 I02 Q01 O02 --mode grounded"
        )
        return {}

    try:
        from rag.embedder import get_embedder
        embedder = get_embedder()
    except Exception as exc:
        print(f"Embedder unavailable: {exc}")
        return {}

    print(f"Running ablation over {len(files)} cases × {len(taus)} thresholds …")
    results: dict[float, list[dict]] = {tau: [] for tau in taus}

    for data in sorted(files, key=lambda d: d.get("case_id", "")):
        cid = data["case_id"]
        cg  = data["claim_graph"]
        for tau in taus:
            q, merges, false_m = _run_at_tau(cg, tau, embedder)
            results[tau].append({"case_id": cid, "Q": q, "merges": merges, "false_merges": false_m})
            print(f"  {cid}  τ={tau:.2f}  Q={q:.3f}  merges={merges}  false≈{false_m}")

    return results


def build_report(results: dict[float, list[dict]]) -> tuple[str, list[dict]]:
    rows = []
    summary = []

    for tau in sorted(results):
        cases = results[tau]
        qs       = [c["Q"] for c in cases if c["Q"] is not None]
        merges   = sum(c["merges"] for c in cases)
        false_m  = sum(c["false_merges"] for c in cases)
        mq       = round(mean(qs), 3) if qs else float("nan")
        prec     = round(1.0 - false_m / max(merges, 1), 3)

        rows.append(f"| {tau:.2f} | {mq:.3f} | {merges} | {false_m} | {prec:.3f} |")
        summary.append({
            "tau": tau, "mean_Q": mq, "total_merges": merges,
            "false_merge_proxy": false_m, "precision_proxy": prec, "n_cases": len(qs),
        })

    # Find recommended τ: highest Q with precision_proxy ≥ 0.90
    eligible = [s for s in summary if s["precision_proxy"] >= 0.90]
    recommended = max(eligible, key=lambda s: s["mean_Q"])["tau"] if eligible else None

    lines = [
        "# Phase 5 — Threshold Ablation Study (τ sweep)",
        "",
        f"**Cases:** {len(next(iter(results.values())))} (grounded, claim_graph stored)",
        f"**Thresholds:** {', '.join(str(t) for t in sorted(results))}",
        "",
        "## Results",
        "",
        "| τ | Mean Q | Total merges | False-merge proxy | Precision proxy |",
        "|---|---|---|---|---|",
        *rows,
        "",
        "**False-merge proxy:** merged nodes where the same tool appears on both",
        "supporting and contradicting sides after the merge.",
        "**Precision proxy:** 1 − (false_merges / total_merges).",
        "",
        f"**Recommended τ** (highest Q with precision ≥ 0.90): **{recommended}**" if recommended else "",
        "",
        "## Interpretation",
        "",
        "Lower τ → more merges → higher Q but lower precision (more false positives).",
        "Higher τ → fewer merges → lower Q but higher precision (conservative).",
        "",
        "The precision floor of 0.90 means we accept at most 1 false merge per 10.",
        "τ = 0.82 (used in Phases 3–4) is validated here against the precision floor.",
        "If the recommended τ differs, re-run Phases 3–4 with the updated threshold.",
    ]

    return "\n".join(l for l in lines), summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--taus", nargs="+", type=float, default=DEFAULT_TAUS)
    args = parser.parse_args()

    SCORING_DIR.mkdir(parents=True, exist_ok=True)
    results = run_ablation(args.taus)
    if not results:
        return

    report, summary = build_report(results)
    out_md   = SCORING_DIR / "ablation_tau.md"
    out_json = SCORING_DIR / "ablation_tau.json"
    out_md.write_text(report, encoding="utf-8")
    out_json.write_text(json.dumps({"sweep": summary}, indent=2), encoding="utf-8")
    print("\n" + report)
    print(f"\nWrote {out_md} and {out_json}")


if __name__ == "__main__":
    main()
