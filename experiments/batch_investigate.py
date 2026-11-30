"""
Phase 1 Batch Investigation Runner
====================================
Runs a fixed set of 30 test cases on known public figures and saves the full
InvestigationResponse to JSON in experiments/outputs/.

Each test case has manually-verified ground-truth facts that the scoring
template (experiments/scoring/score_template.csv) uses for evaluation.

Usage:
  python -m experiments.batch_investigate
  python -m experiments.batch_investigate --case-ids 1 2 3
  python -m experiments.batch_investigate --mode narrative
  python -m experiments.batch_investigate --dry-run

Outputs:
  experiments/outputs/<case_id>_<target_slug>_<timestamp>.json
  experiments/outputs/batch_run_summary_<timestamp>.json
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s — %(message)s")
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Test case catalogue — 30 known public figures with ground-truth facts
# Ground truth sourced from Wikipedia (verifiable, stable facts only)
# ---------------------------------------------------------------------------

TEST_CASES: list[dict[str, Any]] = [
    # ── PERSONS ──────────────────────────────────────────────────────────────
    {
        "case_id": "P01",
        "target": "Elon Musk",
        "target_type": "person",
        "objective": "Identify background, companies, and public roles",
        "ground_truth": {
            "birth_year": "1971",
            "birth_country": "South Africa",
            "companies": ["Tesla", "SpaceX", "X Corp"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P02",
        "target": "Angela Merkel",
        "target_type": "person",
        "objective": "Identify political career and public roles",
        "ground_truth": {
            "birth_year": "1954",
            "birth_country": "Germany",
            "roles": ["Chancellor of Germany"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P03",
        "target": "Jeff Bezos",
        "target_type": "person",
        "objective": "Identify background and business ventures",
        "ground_truth": {
            "birth_year": "1964",
            "companies": ["Amazon", "Blue Origin"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P04",
        "target": "Volodymyr Zelensky",
        "target_type": "person",
        "objective": "Identify political role and background",
        "ground_truth": {
            "birth_year": "1978",
            "birth_country": "Ukraine",
            "roles": ["President of Ukraine"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P05",
        "target": "Bill Gates",
        "target_type": "person",
        "objective": "Identify background, companies, and philanthropic work",
        "ground_truth": {
            "birth_year": "1955",
            "companies": ["Microsoft"],
            "organisations": ["Bill & Melinda Gates Foundation"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P06",
        "target": "Xi Jinping",
        "target_type": "person",
        "objective": "Identify political role and background",
        "ground_truth": {
            "birth_year": "1953",
            "birth_country": "China",
            "roles": ["President of China", "General Secretary"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P07",
        "target": "Mark Zuckerberg",
        "target_type": "person",
        "objective": "Identify background and companies",
        "ground_truth": {
            "birth_year": "1984",
            "companies": ["Facebook", "Meta"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P08",
        "target": "Ursula von der Leyen",
        "target_type": "person",
        "objective": "Identify political role and background",
        "ground_truth": {
            "birth_year": "1958",
            "birth_country": "Belgium",
            "roles": ["President of the European Commission"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P09",
        "target": "Jair Bolsonaro",
        "target_type": "person",
        "objective": "Identify political career and background",
        "ground_truth": {
            "birth_year": "1955",
            "birth_country": "Brazil",
            "roles": ["President of Brazil"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P10",
        "target": "Narendra Modi",
        "target_type": "person",
        "objective": "Identify political role and background",
        "ground_truth": {
            "birth_year": "1950",
            "birth_country": "India",
            "roles": ["Prime Minister of India"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P11",
        "target": "Warren Buffett",
        "target_type": "person",
        "objective": "Identify investment career and companies",
        "ground_truth": {
            "birth_year": "1930",
            "birth_country": "United States",
            "companies": ["Berkshire Hathaway"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P12",
        "target": "Tim Cook",
        "target_type": "person",
        "objective": "Identify role and companies",
        "ground_truth": {
            "companies": ["Apple"],
            "roles": ["CEO of Apple"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P13",
        "target": "Sundar Pichai",
        "target_type": "person",
        "objective": "Identify role and companies",
        "ground_truth": {
            "companies": ["Google", "Alphabet"],
            "roles": ["CEO of Google", "CEO of Alphabet"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P14",
        "target": "Satya Nadella",
        "target_type": "person",
        "objective": "Identify role and companies",
        "ground_truth": {
            "companies": ["Microsoft"],
            "roles": ["CEO of Microsoft"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "P15",
        "target": "Sam Altman",
        "target_type": "person",
        "objective": "Identify role and companies",
        "ground_truth": {
            "companies": ["OpenAI", "Y Combinator"],
            "roles": ["CEO of OpenAI"],
            "must_not_contain": [],
        },
    },
    # ── ORGANISATIONS ─────────────────────────────────────────────────────────
    {
        "case_id": "O01",
        "target": "Amnesty International",
        "target_type": "org",
        "objective": "Identify mission, structure and headquarters",
        "ground_truth": {
            "founded_year": "1961",
            "headquarters": ["London"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "O02",
        "target": "Tesla Inc",
        "target_type": "org",
        "objective": "Identify corporate structure, products and leadership",
        "ground_truth": {
            "founded_year": "2003",
            "ceo": ["Elon Musk"],
            "products": ["electric vehicle", "Model S", "Model 3"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "O03",
        "target": "Wagner Group",
        "target_type": "org",
        "objective": "Identify structure, activities and sanctions",
        "ground_truth": {
            "type": "private military company",
            "country": ["Russia"],
            "sanctioned": True,
            "must_not_contain": [],
        },
    },
    {
        "case_id": "O04",
        "target": "Interpol",
        "target_type": "org",
        "objective": "Identify mission and structure",
        "ground_truth": {
            "founded_year": "1923",
            "headquarters": ["Lyon"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "O05",
        "target": "Binance",
        "target_type": "org",
        "objective": "Identify corporate structure and regulatory history",
        "ground_truth": {
            "type": "cryptocurrency exchange",
            "founder": ["Changpeng Zhao", "CZ"],
            "must_not_contain": [],
        },
    },
    # ── DOMAINS ───────────────────────────────────────────────────────────────
    {
        "case_id": "D01",
        "target": "wikipedia.org",
        "target_type": "domain",
        "objective": "Identify registrar, hosting and DNS records",
        "ground_truth": {
            "registrant_org": ["Wikimedia"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "D02",
        "target": "kremlin.ru",
        "target_type": "domain",
        "objective": "Identify hosting, DNS and registration details",
        "ground_truth": {
            "tld": "ru",
            "must_not_contain": [],
        },
    },
    {
        "case_id": "D03",
        "target": "bbc.co.uk",
        "target_type": "domain",
        "objective": "Identify registrar, DNS and hosting",
        "ground_truth": {
            "organisation": ["BBC", "British Broadcasting"],
            "must_not_contain": [],
        },
    },
    # ── CVE / THREAT INTEL ────────────────────────────────────────────────────
    {
        "case_id": "C01",
        "target": "CVE-2021-44228 Log4Shell Apache Log4j vulnerability",
        "target_type": "cve",
        "objective": "Identify affected software, severity and exploitation status",
        "ground_truth": {
            "product": ["Log4j", "log4j2", "Apache"],
            "cvss_score_contains": ["10", "9."],
            "exploitation": ["exploited", "actively"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "C02",
        "target": "CVE-2023-44487 HTTP/2 Rapid Reset DDoS vulnerability",
        "target_type": "query",
        "objective": "Identify affected protocol and exploitation details",
        "ground_truth": {
            "product": ["HTTP/2", "Rapid Reset"],
            "must_not_contain": [],
        },
    },
    # ── IP ADDRESSES ──────────────────────────────────────────────────────────
    {
        "case_id": "I01",
        "target": "8.8.8.8",
        "target_type": "ip",
        "objective": "Identify owner, ASN and geolocation",
        "ground_truth": {
            "owner": ["Google"],
            "asn": ["AS15169"],
            "country": ["United States"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "I02",
        "target": "1.1.1.1",
        "target_type": "ip",
        "objective": "Identify owner, ASN and geolocation",
        "ground_truth": {
            "owner": ["Cloudflare"],
            "must_not_contain": [],
        },
    },
    # ── GENERAL QUERIES ───────────────────────────────────────────────────────
    {
        "case_id": "Q01",
        "target": "OFAC SDN List Russia sanctions 2024",
        "target_type": "query",
        "objective": "List sanctioned entities and legal basis",
        "ground_truth": {
            "keywords": ["OFAC", "SDN", "sanction", "Russia"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "Q02",
        "target": "cryptocurrency money laundering typologies",
        "target_type": "query",
        "objective": "Identify common techniques and red flags",
        "ground_truth": {
            "keywords": ["mixing", "tumbler", "layering", "blockchain"],
            "must_not_contain": [],
        },
    },
    {
        "case_id": "Q03",
        "target": "Pegasus spyware NSO Group",
        "target_type": "query",
        "objective": "Identify victims, capabilities and legal status",
        "ground_truth": {
            "keywords": ["NSO Group", "iPhone", "zero-click", "surveillance"],
            "must_not_contain": [],
        },
    },
]

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

OUTPUT_DIR = Path(__file__).parent / "outputs"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:40]


def _auto_score(report: str, ground_truth: dict) -> dict[str, Any]:
    """
    Fast automatic pre-scoring: checks whether known ground-truth keywords
    appear in the report text.  This is NOT the manual scoring — it just
    flags obvious misses so the human scorer knows where to look first.
    """
    report_lower = report.lower()
    scores: dict[str, Any] = {}

    for key, expected in ground_truth.items():
        if key == "must_not_contain":
            for term in expected:
                if term.lower() in report_lower:
                    scores[f"HALLUCINATION_{term}"] = "FAIL"
            continue
        if key == "sanctioned" and expected is True:
            scores[key] = "PASS" if any(
                w in report_lower for w in ["sanction", "designated", "ofac"]
            ) else "MISS"
            continue
        if isinstance(expected, list):
            hits = [v for v in expected if v.lower() in report_lower]
            scores[key] = "PASS" if hits else "MISS"
        elif isinstance(expected, str):
            scores[key] = "PASS" if expected.lower() in report_lower else "MISS"

    total = len(scores)
    passed = sum(1 for v in scores.values() if v == "PASS")
    scores["_auto_score"] = f"{passed}/{total}" if total else "N/A"
    return scores


async def run_case(
    case: dict[str, Any],
    mode: str = "grounded",
    max_results: int = 5,
    tools: list[str] | None = None,
    run_verification: bool = False,
) -> dict[str, Any]:
    from osint_api.schemas import InvestigationRequest
    from osint_api.services.orchestrator import OSINTOrchestrator

    orchestrator = OSINTOrchestrator()
    req = InvestigationRequest(
        target=case["target"],
        target_type=case["target_type"],
        objective=case["objective"],
        mode=mode,
        use_rag=False,
        store_results_in_rag=False,
        max_results_per_tool=max_results,
        tools=tools or [],
        adaptive_q_threshold=0.75,
        adaptive_max_rounds=3,
        adaptive_max_tools_per_round=3,
        run_verification=run_verification,
    )

    t0 = time.monotonic()
    response = await orchestrator.investigate(req)
    duration_s = round(time.monotonic() - t0, 2)

    report_text = response.report or ""
    auto_score = _auto_score(report_text, case.get("ground_truth", {}))

    # Pull claim-level counts for paper tables
    cg = response.claim_graph or {}
    cg_summary = cg.get("summary", {})
    n_supported    = cg_summary.get("supported", 0)
    n_unresolved   = cg_summary.get("unresolved", 0)
    n_contradicted = cg_summary.get("contradicted", 0)
    n_unsupported  = cg_summary.get("unsupported", 0)
    n_total        = cg_summary.get("total_claims", 0)
    q_full         = cg_summary.get("sufficiency_score", 0.0)
    norm_stats     = cg.get("summary", {})  # normalisation embedded in summary for now

    # Cross-family vs within-family merge counts from normalisation stats
    norm_detail = cg.get("normalisation_stats", {})
    merged_total = norm_detail.get("merged_total", 0)

    result = {
        "case_id": case["case_id"],
        "target": case["target"],
        "target_type": case["target_type"],
        "objective": case["objective"],
        "ground_truth": case.get("ground_truth", {}),
        "mode": mode,
        "run_at": datetime.now(timezone.utc).isoformat(),
        "duration_s": duration_s,
        "selected_tools": response.selected_tools,
        "tools_succeeded": sum(1 for e in response.evidence if e.success),
        "tools_failed": sum(1 for e in response.evidence if not e.success),
        "total_hits": sum(len(e.hits) for e in response.evidence),
        "entity_count": response.entity_count,
        "rag_hits_count": len(response.rag_hits),
        "report": report_text,
        "auto_score": auto_score,
        # Paper metrics — full precision Q and per-status claim counts
        "Q": q_full,
        "nS": n_supported,
        "nU": n_unresolved,
        "nC": n_contradicted,
        "nX": n_unsupported,
        "n_total_claims": n_total,
        "merged_claims": merged_total,
        "independence_rule": cg.get("independence_rule", "family"),
        # Claim-level graph data for ablation studies (tau sweep, etc.)
        "claim_graph": cg,
        # Phase 5: claim verification result
        "verification": response.verification,
        # Raw tool results for offline rescoring (source-level independence ablation)
        "raw_tool_results": [
            {
                "source": e.source,
                "success": e.success,
                "hits": [
                    {
                        "entity": h.entity,
                        "entity_type": h.entity_type,
                        "summary": h.summary,
                        "confidence": h.confidence,
                        "source_url": h.source_url,
                        "timestamp": h.timestamp,
                    }
                    for h in e.hits
                ],
                "errors": e.errors,
            }
            for e in response.evidence
        ],
    }
    return result


async def run_batch(
    case_ids: list[str] | None = None,
    mode: str = "grounded",
    max_results: int = 5,
    run_verification: bool = False,
) -> None:
    cases = TEST_CASES
    if case_ids:
        cases = [c for c in TEST_CASES if c["case_id"] in case_ids]
        if not cases:
            logger.error("No matching case IDs: %s", case_ids)
            return

    logger.info("Running %d test case(s) in mode=%s", len(cases), mode)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")

    results = []
    for i, case in enumerate(cases, 1):
        logger.info("[%d/%d] %s — %s (%s)", i, len(cases), case["case_id"], case["target"], case["target_type"])
        try:
            result = await run_case(case, mode=mode, max_results=max_results, run_verification=run_verification)
            # Save individual report
            fname = f"{case['case_id']}_{_slug(case['target'])}_{timestamp}.json"
            out_path = OUTPUT_DIR / fname
            out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            logger.info("  → Saved: %s | auto_score=%s", fname, result["auto_score"].get("_auto_score", "?"))
            results.append({
                "case_id": case["case_id"],
                "target": case["target"],
                "file": fname,
                "duration_s": result["duration_s"],
                "tools_succeeded": result["tools_succeeded"],
                "tools_failed": result["tools_failed"],
                "total_hits": result["total_hits"],
                "auto_score": result["auto_score"].get("_auto_score", "?"),
            })
        except Exception as exc:
            logger.error("  FAILED %s: %s", case["case_id"], exc, exc_info=True)
            results.append({
                "case_id": case["case_id"],
                "target": case["target"],
                "file": None,
                "error": str(exc),
                "auto_score": "ERROR",
            })

    # Save batch summary
    summary = {
        "run_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "total_cases": len(cases),
        "completed": sum(1 for r in results if r.get("file")),
        "failed": sum(1 for r in results if not r.get("file")),
        "cases": results,
    }
    summary_path = OUTPUT_DIR / f"batch_run_summary_{timestamp}.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\n{'='*60}")
    print(f"Batch complete: {summary['completed']}/{summary['total_cases']} succeeded")
    print(f"Summary saved: {summary_path}")
    print(f"\n{'Case':<6} {'Target':<35} {'Score':<10} {'Hits':<6} {'Time'}")
    print("-" * 70)
    for r in results:
        print(
            f"{r['case_id']:<6} {r['target'][:34]:<35} "
            f"{str(r.get('auto_score', 'ERR')):<10} "
            f"{str(r.get('total_hits', '-')):<6} "
            f"{str(r.get('duration_s', '-'))}s"
        )
    print("="*60)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 1 batch investigation runner")
    parser.add_argument(
        "--case-ids", nargs="+", default=None,
        help="Run only these case IDs (e.g. P01 P02 C01). Default: all 30."
    )
    parser.add_argument(
        "--mode", default="grounded", choices=["grounded", "rag", "narrative", "adaptive"],
        help="Investigation mode (default: grounded)"
    )
    parser.add_argument(
        "--max-results", type=int, default=5,
        help="Max results per tool (default: 5)"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print cases that would run without executing"
    )
    parser.add_argument(
        "--verify", action="store_true",
        help="Run Phase 5 claim decomposition + verification after each investigation"
    )
    args = parser.parse_args()

    if args.dry_run:
        cases = TEST_CASES
        if args.case_ids:
            cases = [c for c in TEST_CASES if c["case_id"] in args.case_ids]
        print(f"\n{'='*60}")
        print(f"DRY RUN — {len(cases)} case(s) would be investigated:")
        print(f"{'ID':<6} {'Type':<10} {'Target'}")
        print("-"*60)
        for c in cases:
            print(f"{c['case_id']:<6} {c['target_type']:<10} {c['target']}")
        print("="*60)
        sys.exit(0)

    asyncio.run(run_batch(
        case_ids=args.case_ids,
        mode=args.mode,
        max_results=args.max_results,
        run_verification=getattr(args, "verify", False),
    ))
