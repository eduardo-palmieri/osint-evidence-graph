"""
Build Benchmark v2  —  Phase 5
================================
Extends the 30-case B3 benchmark to 50 cases and annotates each with
Wikipedia-sourced ground-truth claims.

New cases (20 added to the existing 30)
-----------------------------------------
Type breakdown of additions:
  P (person)     +5  →  P20–P24
  O (org)        +5  →  O10–O14
  D (domain)     +3  →  D10–D12
  I (IP)         +3  →  I10–I12
  C (CVE)        +2  →  C10–C11
  Q (query)      +2  →  Q10–Q11

Ground-truth pipeline
----------------------
For each case, queries Wikipedia (via the MediaWiki REST API) and extracts
factual sentences about the target as candidate ground-truth claims.

Each ground-truth claim is stored as:
  {
    "entity":     str,
    "claim_type": str,     # coarse category
    "claim_text": str,     # atomic fact
    "source_url": str,     # Wikipedia URL
    "verified":   bool     # False until a human confirms
  }

This provides a human-reviewable annotation layer rather than requiring
full manual annotation up front.  The "verified" field defaults to False
and is set to True during human evaluation (Phase 6).

Usage
-----
    .\\venv311\\Scripts\\python.exe -m experiments.build_benchmark_v2

Output
------
    experiments/scoring/benchmark_v2.json   — 50-case benchmark
    experiments/scoring/benchmark_v2_gt.md  — ground-truth annotation table
"""
from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path

import httpx

logging.basicConfig(level=logging.INFO, format="%(levelname)s — %(message)s")
logger = logging.getLogger(__name__)

SCORING_DIR = Path("experiments/scoring")

# ── New 20 cases ──────────────────────────────────────────────────────────────

NEW_CASES = [
    # ── Persons (public figures, public interest) ──────────────────────────
    {"case_id": "P20", "target": "Angela Merkel",           "target_type": "person",
     "wiki_title": "Angela Merkel",
     "objective": "Background and political career of Angela Merkel"},
    {"case_id": "P21", "target": "Tim Cook",                "target_type": "person",
     "wiki_title": "Tim Cook",
     "objective": "Role and background of Tim Cook as Apple CEO"},
    {"case_id": "P22", "target": "Sundar Pichai",           "target_type": "person",
     "wiki_title": "Sundar Pichai",
     "objective": "Background and role of Sundar Pichai at Google"},
    {"case_id": "P23", "target": "Vladimir Putin",          "target_type": "person",
     "wiki_title": "Vladimir Putin",
     "objective": "Political role and background of Vladimir Putin"},
    {"case_id": "P24", "target": "Ursula von der Leyen",    "target_type": "person",
     "wiki_title": "Ursula von der Leyen",
     "objective": "Role and background of Ursula von der Leyen"},

    # ── Organisations (public companies / intergovernmental) ───────────────
    {"case_id": "O10", "target": "Apple Inc",               "target_type": "org",
     "wiki_title": "Apple Inc.",
     "objective": "Corporate profile and recent activity of Apple Inc"},
    {"case_id": "O11", "target": "Microsoft Corporation",   "target_type": "org",
     "wiki_title": "Microsoft",
     "objective": "Corporate profile and leadership of Microsoft"},
    {"case_id": "O12", "target": "United Nations",          "target_type": "org",
     "wiki_title": "United Nations",
     "objective": "Structure, membership, and mandate of the United Nations"},
    {"case_id": "O13", "target": "Interpol",                "target_type": "org",
     "wiki_title": "Interpol",
     "objective": "Role, structure, and headquarters of Interpol"},
    {"case_id": "O14", "target": "OpenAI",                  "target_type": "org",
     "wiki_title": "OpenAI",
     "objective": "Background, funding, and products of OpenAI"},

    # ── Domains ────────────────────────────────────────────────────────────
    {"case_id": "D10", "target": "github.com",              "target_type": "domain",
     "wiki_title": "GitHub",
     "objective": "Infrastructure and ownership of github.com"},
    {"case_id": "D11", "target": "cloudflare.com",          "target_type": "domain",
     "wiki_title": "Cloudflare",
     "objective": "Organisation behind cloudflare.com and its services"},
    {"case_id": "D12", "target": "shodan.io",               "target_type": "domain",
     "wiki_title": "Shodan (website)",
     "objective": "Organisation and purpose behind shodan.io"},

    # ── IPs (well-known public infrastructure) ─────────────────────────────
    {"case_id": "I10", "target": "8.8.8.8",                 "target_type": "ip",
     "wiki_title": "Google Public DNS",
     "objective": "Owner, purpose, and abuse history of 8.8.8.8"},
    {"case_id": "I11", "target": "9.9.9.9",                 "target_type": "ip",
     "wiki_title": "Quad9",
     "objective": "Owner and purpose of the Quad9 DNS resolver 9.9.9.9"},
    {"case_id": "I12", "target": "208.67.222.222",          "target_type": "ip",
     "wiki_title": "OpenDNS",
     "objective": "Owner and purpose of OpenDNS resolver 208.67.222.222"},

    # ── CVEs ───────────────────────────────────────────────────────────────
    {"case_id": "C10", "target": "CVE-2017-0144 EternalBlue SMB vulnerability",
     "target_type": "query",
     "wiki_title": "EternalBlue",
     "objective": "Technical details and exploitation history of EternalBlue CVE-2017-0144"},
    {"case_id": "C11", "target": "CVE-2014-0160 Heartbleed OpenSSL vulnerability",
     "target_type": "query",
     "wiki_title": "Heartbleed",
     "objective": "Technical impact and patch history of Heartbleed CVE-2014-0160"},

    # ── Queries ────────────────────────────────────────────────────────────
    {"case_id": "Q10", "target": "GDPR General Data Protection Regulation enforcement 2024",
     "target_type": "query",
     "wiki_title": "General Data Protection Regulation",
     "objective": "Enforcement actions and fines under GDPR in recent years"},
    {"case_id": "Q11", "target": "Colonial Pipeline ransomware attack 2021",
     "target_type": "query",
     "wiki_title": "Colonial Pipeline ransomware attack",
     "objective": "Attribution, impact, and response to the 2021 Colonial Pipeline attack"},
]

# ── Wikipedia ground-truth extractor ─────────────────────────────────────────

_WIKI_API = "https://en.wikipedia.org/w/api.php"
_CLAIM_TYPE_HINTS = {
    "born":        "date",
    "founded":     "date",
    "established": "date",
    "ceo":         "employment",
    "chairman":    "employment",
    "president":   "employment",
    "headquarter": "location",
    "located":     "location",
    "subsidiary":  "relationship",
    "acquired":    "relationship",
    "revenue":     "financial",
    "employee":    "financial",
    "vulnerabilit":"technical",
    "exploit":     "technical",
    "patch":       "technical",
    "sanction":    "legal",
    "charged":     "legal",
    "arrested":    "legal",
}


def _infer_claim_type(sentence: str) -> str:
    s = sentence.lower()
    for kw, ctype in _CLAIM_TYPE_HINTS.items():
        if kw in s:
            return ctype
    return "identity"


def _fetch_wikipedia_summary(wiki_title: str) -> str | None:
    """Fetch the Wikipedia summary via the REST v1 endpoint (no auth required)."""
    slug = wiki_title.replace(" ", "_")
    url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{slug}"
    try:
        resp = httpx.get(
            url,
            headers={"User-Agent": "OSINT-LLM-Research/1.0 (academic; contact: research@example.com)"},
            follow_redirects=True,
            timeout=15.0,
        )
        resp.raise_for_status()
        data = resp.json()
        extract = data.get("extract", "")
        return extract[:3000] if extract else None
    except Exception as exc:
        logger.warning("Wikipedia REST fetch failed for %r: %s", wiki_title, exc)
    return None


def _extract_ground_truth_claims(
    wiki_title: str,
    target: str,
    entity: str,
) -> list[dict]:
    """
    Extract ≤15 candidate ground-truth claims from the Wikipedia intro.
    Each claim is one atomic sentence from the introduction.
    """
    text = _fetch_wikipedia_summary(wiki_title)
    if not text:
        return []

    # Split into sentences; keep substantive ones (≥20 chars, not headings)
    sentences = re.split(r"(?<=[.!?])\s+", text)
    claims = []
    for sent in sentences:
        sent = sent.strip()
        if len(sent) < 20 or sent.startswith("=="):
            continue
        # Skip sentences that are entirely about the Wikipedia page itself
        if sent.lower().startswith("this article"):
            continue
        claims.append({
            "entity":     entity,
            "claim_type": _infer_claim_type(sent),
            "claim_text": sent[:300],
            "source_url": f"https://en.wikipedia.org/wiki/{wiki_title.replace(' ', '_')}",
            "verified":   False,
        })
        if len(claims) >= 15:
            break

    return claims


# ── Load existing B3 ──────────────────────────────────────────────────────────

def _load_b3() -> dict:
    b3_path = SCORING_DIR / "baseline_B3.json"
    if not b3_path.exists():
        raise FileNotFoundError(f"B3 benchmark not found: {b3_path}")
    return json.loads(b3_path.read_text(encoding="utf-8"))


# ── Main ──────────────────────────────────────────────────────────────────────

def build_benchmark_v2() -> None:
    SCORING_DIR.mkdir(parents=True, exist_ok=True)

    b3 = _load_b3()
    existing_cases = b3.get("cases_detail", [])

    # Add ground-truth field to existing cases (fetch Wikipedia where possible)
    # For the existing 30 cases, ground truth will be populated opportunistically.
    # We only fetch for the 20 new cases here.

    logger.info("Building ground-truth claims for %d new cases …", len(NEW_CASES))
    new_cases_with_gt = []
    for case in NEW_CASES:
        entity = case["target"].split()[0] if case["target_type"] in {"person", "org"} else case["target"]
        wiki_title = case.pop("wiki_title")

        logger.info("  %s — %s", case["case_id"], wiki_title)
        gt_claims = _extract_ground_truth_claims(wiki_title, case["target"], entity)
        time.sleep(0.3)   # polite rate limiting

        new_cases_with_gt.append({
            **case,
            # Fields matching B3 structure
            "duration_s":          None,
            "tools_succeeded":     None,
            "tools_failed":        None,
            "total_hits":          None,
            "claims_total":        None,
            "claims_supported":    None,
            "claims_unresolved":   None,
            "claims_contradicted": None,
            "claims_unsupported":  None,
            "Q_recomputed":        None,
            "auto_score":          None,
            "file":                None,
            # Phase 5 additions
            "ground_truth_claims": gt_claims,
            "gt_claim_count":      len(gt_claims),
        })
        logger.info("    → %d ground-truth claims", len(gt_claims))

    # Add empty ground_truth_claims to existing B3 cases
    existing_with_gt = []
    for case in existing_cases:
        existing_with_gt.append({
            **case,
            "ground_truth_claims": [],
            "gt_claim_count":      0,
        })

    all_cases = existing_with_gt + new_cases_with_gt

    benchmark_v2 = {
        "version":      "2.0",
        "date":         __import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime("%Y-%m-%d"),
        "cases":        len(all_cases),
        "cases_new":    len(NEW_CASES),
        "cases_detail": all_cases,
        "metrics":      b3.get("metrics", {}),
        "notes": (
            "Phase 5 benchmark. 30 cases from B3 baseline + 20 new cases. "
            "ground_truth_claims are Wikipedia-sourced atomic facts (verified=False until human review). "
            "New cases (D/I/C/Q/P/O suffixes 10+) have not yet been run through the investigation pipeline."
        ),
    }

    out_path = SCORING_DIR / "benchmark_v2.json"
    out_path.write_text(json.dumps(benchmark_v2, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.info("Wrote %s (%d cases)", out_path, len(all_cases))

    # ── Markdown annotation table ──────────────────────────────────────────
    lines = [
        "# Benchmark v2 — Ground-Truth Annotation Table",
        "",
        f"**Total cases:** {len(all_cases)} (30 from B3 + 20 new)",
        "",
        "Ground-truth claims are Wikipedia-sourced.  "
        "`verified=false` until a human reviewer confirms each claim.",
        "",
        "---",
        "",
    ]
    for case in new_cases_with_gt:
        lines.append(f"## {case['case_id']} — {case['target']} ({case['target_type']})")
        lines.append("")
        lines.append(f"**Objective:** {case['objective']}")
        lines.append("")
        if case["ground_truth_claims"]:
            lines.append("| # | Claim | Type | Verified |")
            lines.append("|---|---|---|---|")
            for i, c in enumerate(case["ground_truth_claims"], 1):
                lines.append(f"| {i} | {c['claim_text'][:100]} | {c['claim_type']} | ☐ |")
        else:
            lines.append("*No Wikipedia ground truth available — requires manual annotation.*")
        lines.append("")

    md_path = SCORING_DIR / "benchmark_v2_gt.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    logger.info("Wrote %s", md_path)

    print(f"\nBenchmark v2 built: {len(all_cases)} cases")
    print(f"  Existing B3 cases:  {len(existing_with_gt)}")
    print(f"  New cases:          {len(new_cases_with_gt)}")
    total_gt = sum(c["gt_claim_count"] for c in new_cases_with_gt)
    print(f"  Ground-truth claims (new cases): {total_gt}")
    print(f"\nFiles: {out_path}, {md_path}")


if __name__ == "__main__":
    build_benchmark_v2()
