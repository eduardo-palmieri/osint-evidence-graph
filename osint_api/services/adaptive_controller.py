"""
Adaptive Investigation Controller
===================================
Implements the supervisor's recommended formula:

    a* = argmax_a  E[ΔQ | a] / C(a)

where:
  a      = a candidate tool action
  E[ΔQ]  = expected improvement in evidence sufficiency score Q
  C(a)   = cost of running the action (latency + rate-limit risk)

The controller replaces the static select_tools() lookup with an iterative
decision loop:

  1. Run a cheap "seed" set of tools to establish an initial evidence graph.
  2. Score every unused tool: E[ΔQ] / C(a).
  3. Run the highest-scoring tool.
  4. Update the graph.  Repeat until Q ≥ threshold or budget exhausted.

Scientific motivation
---------------------
The B3 baseline showed 97.2% UNRESOLVED claims — not because evidence is
absent, but because each fact came from exactly one source, so it could not
be independently corroborated.  The adaptive controller solves this by
actively selecting tools that are likely to corroborate specific unresolved
claim types.

Tool scoring model  (E[ΔQ] estimate)
--------------------------------------
Since we do not yet have a trained model for E[ΔQ], we use a structured
heuristic that is epistemically honest and interpretable:

  E[ΔQ | a] = coverage_score(a, gap_types)
             × independence_score(a, tools_already_run)
             × freshness_score(a)

  coverage_score   : how well does tool a address the claim types that are
                     currently unresolved or missing?
  independence_score: does tool a draw from a different data source than
                     tools already run?  (penalises adding a 4th news tool
                     when 3 already failed to corroborate a claim)
  freshness_score  : simple recency proxy — has this tool already been run?

This heuristic produces a ranked list that a future learned model can replace
by simply swapping the _score_tool() method.

"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from osint_api.schemas import InvestigationRequest, ToolResult
from osint_api.services.evidence_graph import EvidenceStateGraph
from osint_api.services.source_families import get_family, get_seed_tools

logger = logging.getLogger(__name__)


# ── Tool metadata catalogue ───────────────────────────────────────────────────
# Maps tool_name → {claim_types it addresses, data_family, base_cost_s}
# claim_types: which claim categories this tool is likely to surface
# data_family: tools in the same family share data sources — running two from
#              the same family gives little independence gain
# base_cost_s: estimated wall-clock seconds (used as C(a) denominator)

TOOL_METADATA: dict[str, dict[str, Any]] = {
    # ── Identity / biography ──────────────────────────────────────────────
    "wikipedia":        {"types": ["date_birth", "employment", "location", "relationship", "general"], "family": "wiki",       "cost": 2},
    "wikidata":         {"types": ["date_birth", "employment", "location", "relationship", "general"], "family": "wiki",       "cost": 2},
    "opensanctions":    {"types": ["sanction", "corporate", "employment"],                             "family": "sanctions",  "cost": 3},
    "ofac_sanctions":   {"types": ["sanction"],                                                        "family": "sanctions",  "cost": 4},
    "opencorporates":   {"types": ["corporate", "employment", "location"],                             "family": "corporate",  "cost": 3},
    # ── People enrichment ─────────────────────────────────────────────────
    "peopledatalabs":   {"types": ["date_birth", "employment", "location", "contact_email", "contact_phone"], "family": "people_api", "cost": 4},
    "fullcontact":      {"types": ["date_birth", "employment", "location", "contact_email"],           "family": "people_api", "cost": 4},
    "apollo":           {"types": ["employment", "corporate", "contact_email"],                        "family": "people_api", "cost": 4},
    "skiptracing":      {"types": ["location", "contact_phone", "contact_email"],                      "family": "people_api", "cost": 5},
    # ── Social / usernames ────────────────────────────────────────────────
    "sherlock":         {"types": ["general", "contact_email"],                                        "family": "username",   "cost": 15},
    "maigret":          {"types": ["general", "contact_email"],                                        "family": "username",   "cost": 20},
    "whatsmyname":      {"types": ["general"],                                                         "family": "username",   "cost": 15},
    "social_analyzer":  {"types": ["general"],                                                         "family": "username",   "cost": 10},
    "twitter":          {"types": ["general", "employment"],                                           "family": "social",     "cost": 3},
    "github":           {"types": ["general", "employment"],                                           "family": "social",     "cost": 2},
    "linkedin":         {"types": ["employment", "corporate"],                                         "family": "social",     "cost": 5},
    "instagram_scraper":{"types": ["general", "location"],                                             "family": "social",     "cost": 5},
    "facebook":         {"types": ["general", "location", "relationship"],                             "family": "social",     "cost": 5},
    "tiktok":           {"types": ["general"],                                                         "family": "social",     "cost": 3},
    # ── Breach / dark web ─────────────────────────────────────────────────
    "hibp":             {"types": ["breach", "contact_email"],                                         "family": "breach",     "cost": 2},
    "intelx":           {"types": ["breach", "contact_email", "contact_phone"],                        "family": "breach",     "cost": 5},
    "breachdirectory":  {"types": ["breach", "contact_email"],                                         "family": "breach",     "cost": 3},
    "leaklookup":       {"types": ["breach", "contact_email"],                                         "family": "breach",     "cost": 3},
    "hudsonrock":       {"types": ["breach", "contact_email"],                                         "family": "breach",     "cost": 3},
    # ── News / media ──────────────────────────────────────────────────────
    "news":             {"types": ["general", "employment", "sanction"],                               "family": "news",       "cost": 3},
    "gdelt":            {"types": ["general", "location"],                                             "family": "news",       "cost": 3},
    "gnews":            {"types": ["general"],                                                         "family": "news",       "cost": 2},
    "thenewsapi":       {"types": ["general"],                                                         "family": "news",       "cost": 2},
    "worldnews":        {"types": ["general"],                                                         "family": "news",       "cost": 2},
    "eventregistry":    {"types": ["general", "location"],                                             "family": "news",       "cost": 3},
    # ── Network / infra ───────────────────────────────────────────────────
    "whois":            {"types": ["corporate", "location", "contact_email"],                          "family": "dns",        "cost": 2},
    "shodan":           {"types": ["general"],                                                         "family": "shodan",     "cost": 3},
    "censys":           {"types": ["general"],                                                         "family": "censys",     "cost": 3},
    "virustotal":       {"types": ["general"],                                                         "family": "vt",         "cost": 3},
    "ipinfo":           {"types": ["location", "corporate"],                                           "family": "dns",        "cost": 2},
    "abuseipdb":        {"types": ["general"],                                                         "family": "abuse",      "cost": 2},
    "crt_sh":           {"types": ["corporate", "contact_email"],                                      "family": "dns",        "cost": 2},
    "dns_lookup":       {"types": ["corporate"],                                                       "family": "dns",        "cost": 2},
    # ── Web search ────────────────────────────────────────────────────────
    "search":           {"types": ["general", "employment", "sanction", "corporate"],                  "family": "websearch",  "cost": 4},
    "ahmia":            {"types": ["general", "breach"],                                               "family": "darksearch", "cost": 5},
    # ── Email tools ───────────────────────────────────────────────────────
    "holehe":           {"types": ["contact_email"],                                                   "family": "email",      "cost": 10},
    "mailcat":          {"types": ["contact_email"],                                                   "family": "email",      "cost": 5},
    "hunter":           {"types": ["contact_email", "corporate"],                                      "family": "email",      "cost": 3},
    "emailrep":         {"types": ["contact_email"],                                                   "family": "email",      "cost": 2},
    "email_permutation":{"types": ["contact_email"],                                                   "family": "email",      "cost": 1},
    # ── OSINT frameworks ──────────────────────────────────────────────────
    "spiderfoot":       {"types": ["general", "contact_email", "breach"],                              "family": "framework",  "cost": 60},
    "reconng":          {"types": ["general", "corporate"],                                            "family": "framework",  "cost": 30},
    "theharvester":     {"types": ["contact_email", "general"],                                        "family": "framework",  "cost": 20},
}

# Within-family independence penalty: running a 2nd tool from the same family
# adds less corroboration value.  Canonical families from source_families.py.
_FAMILY_INDEPENDENCE: dict[str, float] = {
    "wiki":        0.1,   # wikidata/wikipedia mirror each other
    "news":        0.4,   # news APIs often re-publish same wire copy
    "data_broker": 0.5,
    "breach":      0.6,
    "social":      0.7,
    "username":    0.5,
    "email":       0.6,
    "infra":       0.6,
    "sanctions":   0.3,
    "framework":   0.8,
    "websearch":   0.5,
    "scan":        0.6,
    "corporate":   0.9,
}

# Which claim types map to which target_type groups
_TYPE_GAP_PRIORITY: dict[str, list[str]] = {
    "person":   ["date_birth", "employment", "location", "relationship", "contact_email", "general"],
    "org":      ["corporate", "employment", "location", "sanction", "general"],
    "domain":   ["corporate", "contact_email", "location", "general"],
    "ip":       ["location", "corporate", "general"],
    "email":    ["contact_email", "breach", "general"],
    "username": ["general", "contact_email"],
    "phone":    ["contact_phone", "location", "general"],
    "query":    ["general", "sanction", "corporate"],
    "cve":      ["general", "sanction"],
}


# ── Scoring dataclass ─────────────────────────────────────────────────────────

@dataclass(order=True)
class ToolScore:
    score: float
    tool_name: str = field(compare=False)
    coverage: float = field(compare=False)
    independence: float = field(compare=False)
    expected_dq: float = field(compare=False)
    cost: float = field(compare=False)


# ── Controller ────────────────────────────────────────────────────────────────

class AdaptiveInvestigationController:
    """
    Iterative evidence-driven tool selector.

    Usage
    -----
    controller = AdaptiveInvestigationController(orchestrator)
    selected, results, graph = await controller.run(req)
    """

    def __init__(
        self,
        orchestrator,                   # OSINTOrchestrator — passed in to avoid circular import
        q_threshold: float = 0.75,      # stop when Q ≥ this value
        max_rounds: int = 4,            # max adaptive rounds after seed
        max_tools_per_round: int = 3,   # top-N tools to run per round
        budget_seconds: float = 300.0,  # wall-clock budget for adaptive phase
    ) -> None:
        self.orchestrator = orchestrator
        self.q_threshold = q_threshold
        self.max_rounds = max_rounds
        self.max_tools_per_round = max_tools_per_round
        self.budget_seconds = budget_seconds

    # ── Public entry point ────────────────────────────────────────────────────

    async def run(
        self, req: InvestigationRequest
    ) -> tuple[list[str], list[ToolResult], EvidenceStateGraph]:
        """
        Run the adaptive investigation loop.

        Returns
        -------
        selected_tools : all tool names run (seed + adaptive)
        all_results    : all ToolResult objects collected
        graph          : final EvidenceStateGraph
        """
        t0 = time.monotonic()
        all_results: list[ToolResult] = []
        all_selected: list[str] = []

        # ── Round 0: seed run ────────────────────────────────────────────────
        # Use SEED_TOOLS (3–5 tools, ≥3 distinct families) as the seed set.
        # Falls back to orchestrator.select_tools() if no seed defined.
        seed_tools = [
            t for t in get_seed_tools(req.target_type)
            if self.orchestrator.registry.get(t)
        ] or self.orchestrator.select_tools(req)
        logger.info("[Adaptive] Seed round: %d tools %s", len(seed_tools), seed_tools)
        seed_results = await self._run_tools(req, seed_tools)
        all_results.extend(seed_results)
        all_selected.extend(seed_tools)

        graph = EvidenceStateGraph.from_tool_results(
            req.target, req.target_type, seed_results, req.objective
        )
        gaps = graph.evidence_gaps()
        logger.info(
            "[Adaptive] After seed: Q=%.3f  supported=%d  unresolved=%d  contradicted=%d",
            gaps["sufficiency_score"], gaps["supported"], gaps["unresolved"], gaps["contradicted"],
        )

        if gaps["sufficiency_score"] >= self.q_threshold:
            logger.info("[Adaptive] Q threshold reached after seed — no adaptive rounds needed.")
            return all_selected, all_results, graph

        # ── Adaptive rounds ───────────────────────────────────────────────────
        for round_num in range(1, self.max_rounds + 1):
            elapsed = time.monotonic() - t0
            if elapsed >= self.budget_seconds:
                logger.info("[Adaptive] Budget exhausted after %.0fs — stopping.", elapsed)
                break

            gaps = graph.evidence_gaps()
            if gaps["sufficiency_score"] >= self.q_threshold:
                logger.info("[Adaptive] Q=%.3f ≥ threshold %.3f — stopping.", gaps["sufficiency_score"], self.q_threshold)
                break

            # Score candidate tools
            candidates = self._rank_tools(
                target_type=req.target_type,
                gaps=gaps,
                tools_already_run=set(all_selected),
            )
            if not candidates:
                logger.info("[Adaptive] No candidate tools remaining — stopping.")
                break

            top = candidates[: self.max_tools_per_round]
            tool_names = [c.tool_name for c in top]
            logger.info(
                "[Adaptive] Round %d: running %s (scores: %s)",
                round_num,
                tool_names,
                [f"{c.score:.3f}" for c in top],
            )

            new_results = await self._run_tools(req, tool_names)
            all_results.extend(new_results)
            all_selected.extend(tool_names)

            # Rebuild graph with all evidence so far
            graph = EvidenceStateGraph.from_tool_results(
                req.target, req.target_type, all_results, req.objective
            )
            new_gaps = graph.evidence_gaps()
            dq = new_gaps["sufficiency_score"] - gaps["sufficiency_score"]
            logger.info(
                "[Adaptive] Round %d complete: Q=%.3f (ΔQ=+%.3f)  "
                "supported=%d  unresolved=%d  contradicted=%d  "
                "tools_used=%d  independent_sources=%d",
                round_num,
                new_gaps["sufficiency_score"],
                dq,
                new_gaps["supported"],
                new_gaps["unresolved"],
                new_gaps["contradicted"],
                len(new_gaps["tools_used"]),
                new_gaps["independent_source_count"],
            )
            # Per-tool score log for paper appendix
            for ts in top:
                logger.debug(
                    "[Adaptive] Round %d tool_score: tool=%s score=%.4f "
                    "coverage=%.3f independence=%.3f expected_dq=%.3f cost=%.0f family=%s",
                    round_num, ts.tool_name, ts.score,
                    ts.coverage, ts.independence, ts.expected_dq, ts.cost,
                    get_family(ts.tool_name),
                )

        return all_selected, all_results, graph

    # ── Tool scoring ──────────────────────────────────────────────────────────

    def _rank_tools(
        self,
        target_type: str,
        gaps: dict[str, Any],
        tools_already_run: set[str],
    ) -> list[ToolScore]:
        """
        Score every available tool not yet run and return them sorted descending.

        E[ΔQ | a] = coverage(a) × independence(a) × freshness(a)
        final_score = E[ΔQ | a] / C(a)
        """
        gap_types: set[str] = set(gaps.get("claim_types_needing_evidence", []))
        conflict_types: set[str] = set(gaps.get("claim_types_with_conflicts", []))
        families_run: set[str] = {get_family(t) for t in tools_already_run}
        priority_types = _TYPE_GAP_PRIORITY.get(target_type, ["general"])

        # Tools that make sense per target_type (hard filter — prevents e.g.
        # instagram_scraper being recommended for an IP address)
        _VALID_BY_TYPE: dict[str, set[str]] = {
            "ip":       {"whois","shodan","censys","ipinfo","abuseipdb","virustotal","greynoise",
                         "shodan_internetdb","ipqualityscore","urlscan","threatfox","urlhaus",
                         "search","bgp_ip","dns_reverse","spiderfoot","reconng","alienvault"},
            "domain":   {"whois","dns_lookup","dns_email_security","crt_sh","wayback_urls",
                         "virustotal","shodan","censys","m365_tenant","hunter","urlscan",
                         "dnsdumpster","threatfox","urlhaus","theharvester","search","ahmia",
                         "spiderfoot","reconng","hackertarget_hostsearch"},
            "email":    {"holehe","mailcat","zehef","hibp","intelx","emailrep","leaklookup",
                         "breachdirectory","hudsonrock","dns_email_security","sherlock","maigret",
                         "whatsmyname","peopledatalabs","fullcontact","search","ahmia"},
            "username": {"sherlock","maigret","whatsmyname","social_analyzer","mailcat",
                         "github","twitter","tiktok","facebook","instagram_scraper","youtube",
                         "linkedin","wikidata","search"},
            "phone":    {"phone_lookup","peopledatalabs","fullcontact","search"},
            "person":   set(TOOL_METADATA.keys()),   # all tools are candidates for persons
            "org":      {"opencorporates","ofac_sanctions","opensanctions","wikidata","wikipedia",
                         "news","gdelt","github","shodan","m365_tenant","apollo","eventregistry",
                         "worldnews","thenewsapi","search","ahmia","spiderfoot"},
            "query":    {"wikipedia","gdelt","news","wikidata","ofac_sanctions","opencorporates",
                         "wayback_urls","github","eventregistry","worldnews","gnews","thenewsapi",
                         "currents","search","reconng"},
            "cve":      {"search","news","virustotal","alienvault","urlscan","threatfox",
                         "urlhaus","github","wikipedia"},
        }
        valid_tools = _VALID_BY_TYPE.get(target_type, set(TOOL_METADATA.keys()))

        scores: list[ToolScore] = []
        for tool_name, meta in TOOL_METADATA.items():
            if tool_name in tools_already_run:
                continue
            # Hard filter: only tools relevant for this target_type
            if tool_name not in valid_tools:
                continue
            # Skip tools not in the registry
            if not self.orchestrator.registry.get(tool_name):
                continue

            tool_types: set[str] = set(meta.get("types", []))
            family: str = get_family(tool_name)   # canonical family from source_families.py
            cost: float = max(1.0, meta.get("cost", 5))

            # Coverage: fraction of gap types this tool addresses,
            # weighted by priority order
            covered_gaps = gap_types & tool_types
            covered_conflicts = conflict_types & tool_types  # bonus for resolving conflicts
            priority_hits = sum(
                1.0 / (priority_types.index(t) + 1)
                for t in covered_gaps
                if t in priority_types
            )
            conflict_bonus = 0.3 * len(covered_conflicts)
            coverage = min(1.0, (priority_hits + conflict_bonus) / max(1, len(gap_types)))

            # Independence: penalise if this family was already well-covered
            family_uses = sum(1 for t in tools_already_run if get_family(t) == family)
            base_indep = _FAMILY_INDEPENDENCE.get(family, 0.7)
            independence = base_indep / (1 + 0.5 * family_uses)

            # Freshness: 1.0 if not run, 0.0 if already run (redundant check)
            freshness = 0.0 if tool_name in tools_already_run else 1.0

            expected_dq = coverage * independence * freshness
            final_score = expected_dq / cost if cost > 0 else 0.0

            if final_score > 0:
                scores.append(ToolScore(
                    score=final_score,
                    tool_name=tool_name,
                    coverage=coverage,
                    independence=independence,
                    expected_dq=expected_dq,
                    cost=cost,
                ))

        scores.sort(reverse=True)
        return scores

    # ── Tool execution ────────────────────────────────────────────────────────

    async def _run_tools(
        self, req: InvestigationRequest, tool_names: list[str]
    ) -> list[ToolResult]:
        user_keys = getattr(req, "api_keys", None)

        async def _invoke(name: str) -> ToolResult:
            try:
                return await asyncio.wait_for(
                    self.orchestrator.invoke_tool(
                        name,
                        req.target,
                        req.target_type,
                        req.max_results_per_tool,
                        user_keys=user_keys,
                        **req.params,
                    ),
                    timeout=120.0,
                )
            except asyncio.TimeoutError:
                return ToolResult(
                    source=name, query=req.target, success=False,
                    errors=[f"{name} timed out after 120s"],
                )
            except Exception as exc:
                return ToolResult(
                    source=name, query=req.target, success=False,
                    errors=[str(exc)],
                )

        results = await asyncio.gather(*[_invoke(n) for n in tool_names], return_exceptions=True)
        normalized: list[ToolResult] = []
        for name, item in zip(tool_names, results):
            if isinstance(item, Exception):
                normalized.append(ToolResult(source=name, query=req.target, success=False, errors=[str(item)]))
            else:
                normalized.append(item)
        return normalized

    # ── Introspection ─────────────────────────────────────────────────────────

    def explain_ranking(
        self,
        target_type: str,
        gaps: dict[str, Any],
        tools_already_run: set[str],
        top_n: int = 10,
    ) -> str:
        """Return a human-readable ranking explanation for logging / thesis."""
        ranked = self._rank_tools(target_type, gaps, tools_already_run)[:top_n]
        lines = [
            f"Top-{top_n} tool recommendations for target_type={target_type}",
            f"Gap types: {gaps.get('claim_types_needing_evidence', [])}",
            f"Q={gaps.get('sufficiency_score', 0):.3f}  "
            f"supported={gaps.get('supported', 0)}  unresolved={gaps.get('unresolved', 0)}",
            "",
            f"{'Rank':<5} {'Tool':<22} {'Score':<8} {'Coverage':<10} {'Indep':<8} {'E[ΔQ]':<8} {'C(a)':<6}",
            "-" * 70,
        ]
        for i, ts in enumerate(ranked, 1):
            lines.append(
                f"{i:<5} {ts.tool_name:<22} {ts.score:<8.4f} "
                f"{ts.coverage:<10.3f} {ts.independence:<8.3f} "
                f"{ts.expected_dq:<8.3f} {ts.cost:<6.0f}"
            )
        return "\n".join(lines)
