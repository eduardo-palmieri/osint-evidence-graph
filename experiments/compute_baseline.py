"""
Recompute Q from stored report counts and write the B3 baseline summary.

Reads all case JSON files, extracts the claim counts from the evidence block,
applies the corrected Q formula, and writes:
  experiments/scoring/baseline_B3.json   — machine-readable baseline
  experiments/scoring/baseline_B3.md     — human-readable thesis table
"""
from __future__ import annotations
import json
import re
from pathlib import Path

OUTPUT_DIR = Path(__file__).parent / "outputs"
SCORING_DIR = Path(__file__).parent / "scoring"
SCORING_DIR.mkdir(exist_ok=True)

# Map case_id → latest output file (deduplicate on case_id, keep largest/most recent)
files: dict[str, Path] = {}
for f in OUTPUT_DIR.glob("*.json"):
    if f.name.startswith("batch_"):
        continue
    j = json.loads(f.read_text(encoding="utf-8"))
    cid = j.get("case_id", "")
    if cid and (cid not in files or f.stat().st_mtime > files[cid].stat().st_mtime):
        files[cid] = f

def recompute_q(supported: int, unresolved: int, contradicted: int, total: int) -> float:
    if total == 0:
        return 0.0
    numerator = (supported * 1.0) + (unresolved * 0.5) - (contradicted * 0.2)
    return round(max(0.0, min(1.0, numerator / total)), 3)

rows = []
for cid in sorted(files):
    j = json.loads(files[cid].read_text(encoding="utf-8"))
    report = j.get("report", "")

    # Extract claim counts from evidence block
    m = re.search(r'(\d+) supported.*?(\d+) contradicted.*?(\d+) unresolved.*?(\d+) unsupported.*?across (\d+) claims', report)
    if m:
        sup, con, unr, uns, tot = int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5])
    else:
        sup = con = unr = uns = tot = 0

    q = recompute_q(sup, unr, con, tot)
    auto = j.get("auto_score", {}).get("_auto_score", "?")

    rows.append({
        "case_id":          cid,
        "target":           j.get("target", ""),
        "target_type":      j.get("target_type", ""),
        "duration_s":       j.get("duration_s", 0),
        "tools_succeeded":  j.get("tools_succeeded", 0),
        "tools_failed":     j.get("tools_failed", 0),
        "total_hits":       j.get("total_hits", 0),
        "claims_total":     tot,
        "claims_supported": sup,
        "claims_unresolved":unr,
        "claims_contradicted": con,
        "claims_unsupported": uns,
        "Q_recomputed":     q,
        "auto_score":       auto,
        "file":             files[cid].name,
    })

# ── Aggregate metrics ───────────────────────────────────────────────────────
total_claims   = sum(r["claims_total"] for r in rows)
total_supp     = sum(r["claims_supported"] for r in rows)
total_unr      = sum(r["claims_unresolved"] for r in rows)
total_con      = sum(r["claims_contradicted"] for r in rows)
total_hits     = sum(r["total_hits"] for r in rows)
mean_q         = round(sum(r["Q_recomputed"] for r in rows) / len(rows), 3) if rows else 0
mean_duration  = round(sum(r["duration_s"] for r in rows) / len(rows), 1) if rows else 0

# Auto-score ratio: sum(passed/total across all cases)
def _ratio(s: str):
    if "/" in str(s):
        a, b = s.split("/")
        return int(a), int(b)
    return 0, 0

auto_passed = sum(_ratio(r["auto_score"])[0] for r in rows)
auto_total  = sum(_ratio(r["auto_score"])[1] for r in rows)
auto_pct    = round(100 * auto_passed / auto_total, 1) if auto_total else 0

tool_ok  = sum(r["tools_succeeded"] for r in rows)
tool_all = sum(r["tools_succeeded"] + r["tools_failed"] for r in rows)
tool_pct = round(100 * tool_ok / tool_all, 1) if tool_all else 0

baseline = {
    "version": "v1.0-baseline",
    "date": "2026-11-13",
    "cases": len(rows),
    "metrics": {
        "mean_Q":                  mean_q,
        "auto_keyword_hit_rate_pct": auto_pct,
        "auto_keyword_pass":       auto_passed,
        "auto_keyword_total":      auto_total,
        "tool_success_rate_pct":   tool_pct,
        "mean_duration_s":         mean_duration,
        "total_claims":            total_claims,
        "supported_rate_pct":      round(100 * total_supp / total_claims, 1) if total_claims else 0,
        "unresolved_rate_pct":     round(100 * total_unr / total_claims, 1) if total_claims else 0,
        "contradiction_rate_pct":  round(100 * total_con / total_claims, 1) if total_claims else 0,
        "total_hits":              total_hits,
    },
    "cases_detail": rows,
}

out_json = SCORING_DIR / "baseline_B3.json"
out_json.write_text(json.dumps(baseline, indent=2, ensure_ascii=False), encoding="utf-8")

# ── Markdown table ───────────────────────────────────────────────────────────
lines = [
    "# B3 Baseline Metrics — v1.0",
    "",
    f"**Date:** 2026-11-13  ",
    f"**Cases:** {len(rows)}  ",
    f"**Mode:** grounded  ",
    "",
    "## Aggregate",
    "",
    "| Metric | Value |",
    "|---|---|",
    f"| Mean Q (evidence sufficiency) | **{mean_q}** |",
    f"| Auto keyword hit rate | **{auto_pct}%** ({auto_passed}/{auto_total}) |",
    f"| Tool success rate | **{tool_pct}%** |",
    f"| Mean investigation duration | **{mean_duration}s** |",
    f"| Supported claim rate | **{round(100*total_supp/total_claims,1) if total_claims else 0}%** ({total_supp}/{total_claims}) |",
    f"| Unresolved claim rate | **{round(100*total_unr/total_claims,1) if total_claims else 0}%** |",
    f"| Contradiction rate | **{round(100*total_con/total_claims,1) if total_claims else 0}%** |",
    "",
    "## Per-Case Results",
    "",
    "| ID | Target | Type | Q | Auto | Hits | Tools OK/All | Time(s) |",
    "|---|---|---|---|---|---|---|---|",
]
for r in rows:
    lines.append(
        f"| {r['case_id']} | {r['target'][:30]} | {r['target_type']} "
        f"| {r['Q_recomputed']} | {r['auto_score']} "
        f"| {r['total_hits']} | {r['tools_succeeded']}/{r['tools_succeeded']+r['tools_failed']} "
        f"| {r['duration_s']} |"
    )

lines += [
    "",
    "## Interpretation",
    "",
    "- **Q** reflects evidence corroboration: most claims come from a single source → UNRESOLVED → Q~0.5. "
    "Q=1.0 requires ≥2 independent sources per claim.",
    "- **Auto keyword hit rate** checks whether known ground-truth keywords appear in the report.",
    "- **Tool success rate** reflects API availability, not system correctness.",
    "- Baseline limitations: static tool selection, no adaptive re-querying, sentence-level claim extraction.",
]

out_md = SCORING_DIR / "baseline_B3.md"
out_md.write_text("\n".join(lines), encoding="utf-8")

print(f"B3 baseline written:")
print(f"  {out_json}")
print(f"  {out_md}")
print(f"\nKey metrics:")
print(f"  Cases           : {len(rows)}")
print(f"  Mean Q          : {mean_q}")
print(f"  Auto hit rate   : {auto_pct}%  ({auto_passed}/{auto_total})")
print(f"  Tool success    : {tool_pct}%")
print(f"  Mean duration   : {mean_duration}s")
print(f"  Supported claims: {round(100*total_supp/total_claims,1) if total_claims else 0}%")
print(f"  Unresolved      : {round(100*total_unr/total_claims,1) if total_claims else 0}%")
print(f"  Contradictions  : {round(100*total_con/total_claims,1) if total_claims else 0}%")
