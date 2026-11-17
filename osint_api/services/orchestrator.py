from __future__ import annotations

import asyncio
import functools
import logging

logger = logging.getLogger(__name__)

from osint_api.config import get_settings
from osint_api.schemas import InvestigationRequest, InvestigationResponse, ToolResult, UserAPIKeys
from osint_api.services.model_service import get_model_service
from osint_api.services.rag_singleton import get_rag_service
from osint_api.services.settings_override import clone_tool_with_settings, merge_settings
from osint_api.services.tool_registry import ToolRegistry


class OSINTOrchestrator:
    def __init__(self) -> None:
        self.registry = ToolRegistry()
        self.rag = get_rag_service()
        self.model = get_model_service()
        self.settings = get_settings()

    def select_tools(self, req: InvestigationRequest) -> list[str]:
        if req.tools:
            return [name for name in req.tools if self.registry.get(name)]

        if req.target_type == "ip":
            return ["whois", "dns_reverse", "ipinfo", "abuseipdb",
                    "bgp_ip", "virustotal", "shodan", "censys",
                    "greynoise", "shodan_internetdb", "ipqualityscore",
                    "urlscan", "threatfox", "urlhaus",
                    "search",
                    "spiderfoot", "reconng"]
        if req.target_type == "domain":
            return ["whois", "dns_lookup", "dns_email_security",
                    "crt_sh", "wayback_urls", "hackertarget_hostsearch",
                    "hackertarget_reverseip", "virustotal", "vt_subdomains",
                    "shodan", "censys", "m365_tenant", "hunter",
                    "hudsonrock", "amass", "oneforall",
                    "urlscan", "dnsdumpster", "threatfox", "urlhaus",
                    "theharvester", "photon",
                    "search", "ahmia",
                    "spiderfoot", "reconng", "maltego"]
        if req.target_type == "username":
            return ["sherlock", "maigret", "whatsmyname", "social_analyzer",
                    "mailcat", "toutatis", "osintgram",
                    "github", "twitter", "telegram",
                    "tiktok", "tiktok_scraper",
                    "facebook", "instagram_scraper",
                    "youtube", "linkedin",
                    "wikidata",
                    "search",
                    "sociallinks", "reconng"]
        if req.target_type == "email":
            return ["holehe", "mailcat", "zehef", "hibp", "intelx",
                    "emailrep", "leaklookup", "breachdirectory",
                    "hudsonrock",
                    "dns_email_security", "sherlock", "maigret", "whatsmyname",
                    "peopledatalabs", "fullcontact",
                    "search", "ahmia",
                    "sociallinks", "reconng"]
        if req.target_type == "phone":
            return ["phone", "numverify", "peopledatalabs", "fullcontact",
                    "search", "sociallinks"]
        if req.target_type == "person":
            return [
                # Identity & sanctions (OFAC + 200 global lists)
                "wikidata", "wikipedia", "opencorporates",
                "ofac_sanctions", "opensanctions",
                # Email permutation (generate + verify candidate emails)
                "email_permutation",
                # Social media
                "twitter", "telegram", "github",
                "tiktok", "tiktok_scraper",
                "facebook", "instagram_scraper",
                "youtube", "linkedin",
                "sherlock", "maigret", "whatsmyname", "social_analyzer",
                "toutatis", "osintgram",
                # Breach / dark web
                "intelx", "breachdirectory",
                # People data APIs — public + enrichment
                "peopledatalabs", "apollo", "fullcontact",
                "skiptracing", "bulkenrichment",
                # News
                "news", "gdelt",
                "eventregistry", "worldnews", "gnews", "thenewsapi", "currents",
                # Web search
                "search",
                # Frameworks
                "spiderfoot", "reconng",
                # Paid / premium
                "sociallinks", "babelx", "maltego",
            ]
        if req.target_type == "org":
            return ["opencorporates", "ofac_sanctions", "opensanctions", "wikidata", "wikipedia",
                    "news", "gdelt", "github", "shodan", "m365_tenant",
                    "apollo", "eventregistry", "worldnews", "thenewsapi",
                    "amass",
                    "search", "ahmia",
                    "spiderfoot", "babelx", "maltego"]
        if req.target_type == "cve":
            return ["nvd", "shodan_exploits", "virustotal", "hybrid_analysis",
                    "github", "wikidata", "wikipedia",
                    "threatfox", "urlhaus", "alienvault",
                    "eventregistry", "gnews",
                    "search"]
        if req.target_type == "query":
            return ["wikipedia", "gdelt", "news", "wikidata", "ofac_sanctions",
                    "opencorporates", "wayback_urls", "github",
                    "eventregistry", "worldnews", "gnews", "thenewsapi", "currents",
                    "search",
                    "babelx", "reconng"]

        return ["wikipedia", "gdelt", "news", "eventregistry", "worldnews",
                "search", "whois"]

    async def invoke_tool(
        self,
        name: str,
        target: str,
        target_type: str,
        max_results: int = 5,
        user_keys: UserAPIKeys | None = None,
        **kwargs,
    ) -> ToolResult:
        tool = self.registry.get(name)
        if not tool:
            return ToolResult(
                source=name,
                query=target,
                success=False,
                errors=[f"Unknown tool: {name}"],
            )
        # Clone the tool with per-request settings so user keys override .env
        # without mutating the shared singleton or affecting other requests.
        if user_keys is not None:
            effective = merge_settings(user_keys)
            tool = clone_tool_with_settings(tool, effective)

        return await tool.run(
            target=target,
            target_type=target_type,
            max_results=max_results,
            **kwargs,
        )

    async def collect(self, req: InvestigationRequest) -> tuple[list[str], list[ToolResult]]:
        selected = self.select_tools(req)
        user_keys = getattr(req, "api_keys", None)

        async def _invoke_with_timeout(name: str) -> ToolResult:
            try:
                return await asyncio.wait_for(
                    self.invoke_tool(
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

        tasks = [_invoke_with_timeout(name) for name in selected]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        normalized: list[ToolResult] = []
        for name, item in zip(selected, results):
            if isinstance(item, Exception):
                normalized.append(
                    ToolResult(
                        source=name,
                        query=req.target,
                        success=False,
                        errors=[str(item)],
                    )
                )
            else:
                normalized.append(item)

        return selected, normalized

    def _evidence_lines(self, tool_results: list[ToolResult]) -> list[str]:
        lines: list[str] = []

        for tr in tool_results:
            if not tr.success:
                lines.append(f"Source {tr.source} returned an error: {'; '.join(tr.errors)}")
                continue

            if not tr.hits:
                lines.append(f"Source {tr.source} returned no hits.")
                continue

            for hit in tr.hits:
                title = f" | Title: {hit.title}" if hit.title else ""
                url = f" | URL: {hit.source_url}" if hit.source_url else ""
                lines.append(
                    f"Source: {tr.source} | Entity: {hit.entity} | Type: {hit.entity_type}"
                    f"{title} | Summary: {hit.summary} | Confidence: {hit.confidence}{url}"
                )

        return lines

    def _rag_lines(self, rag_hits: list[dict], min_score: float = 0.3) -> list[str]:
        lines: list[str] = []
        seen_snippets: set[str] = set()

        for hit in rag_hits[: self.settings.rag_max_docs]:
            score = hit.get("score")
            # Skip irrelevant results — negative or low cosine similarity scores
            if score is not None and score < min_score:
                continue

            metadata = hit.get("metadata", {}) or {}
            source = metadata.get("source", "unknown")
            title = metadata.get("title") or ""
            content = (hit.get("content") or "").strip()

            snippet = content[:300].strip()
            if not snippet:
                continue

            snippet_key = snippet.lower()
            if snippet_key in seen_snippets:
                continue
            seen_snippets.add(snippet_key)

            prefix = f"Score: {score:.2f} | Source: {source}"
            if title:
                prefix += f" | Title: {title}"

            lines.append(f"{prefix} | Content: {snippet}")

        return lines

    def build_narrative_prompt(
        self,
        req: InvestigationRequest,
        evidence_lines: list[str],
        rag_lines: list[str] | None = None,
    ) -> str:
        rag_lines = rag_lines or []

        # Format must match training data exactly — no instruction preamble
        # Training evidence lines: "Source: X | Entity: Y | Type: Z | Summary: short | Confidence: N"
        # Wikipedia lines have 500+ char summaries — parse and truncate to match training distribution
        def _normalize(line: str) -> str:
            kv: dict[str, str] = {}
            for part in line.split(" | "):
                if ": " in part:
                    k, v = part.split(": ", 1)
                    kv[k.strip()] = v.strip()
            if not kv:
                return line[:180]
            src = kv.get("Source", "unknown")
            entity = kv.get("Entity", "")
            etype = kv.get("Type", "")
            summary = kv.get("Summary", "")[:100]
            conf = kv.get("Confidence", "")
            parts = [f"Source: {src}"]
            if entity:
                parts.append(f"Entity: {entity}")
            if etype:
                parts.append(f"Type: {etype}")
            if summary:
                parts.append(f"Summary: {summary}")
            if conf:
                parts.append(f"Confidence: {conf}")
            return " | ".join(parts)

        live_block = "\n".join(f"- {_normalize(line)}" for line in evidence_lines[:8]) if evidence_lines else "- No live evidence collected."

        prompt = (
            f"Target: {req.target} "
            f"Target Type: {req.target_type} "
            f"Objective: {req.objective} "
            f"LIVE_EVIDENCE:\n{live_block}"
        )
        if rag_lines:
            rag_block = "\n".join(f"- {_normalize(line)}" for line in rag_lines[:2])
            prompt += f"\nRAG_MEMORY:\n{rag_block}"
        return prompt

    async def investigate(self, req: InvestigationRequest) -> InvestigationResponse:
        # ── Adaptive mode: use the controller instead of static collect() ────
        if req.mode == "adaptive":
            from osint_api.services.adaptive_controller import AdaptiveInvestigationController
            controller = AdaptiveInvestigationController(
                orchestrator=self,
                q_threshold=req.adaptive_q_threshold,
                max_rounds=req.adaptive_max_rounds,
                max_tools_per_round=req.adaptive_max_tools_per_round,
            )
            selected_tools, evidence, evidence_graph = await controller.run(req)
        else:
            selected_tools, evidence = await self.collect(req)
            evidence_graph = None  # built below

        rag_hits: list[dict] = []

        if req.store_results_in_rag:
            self.rag.ingest_tool_results(req.target, req.objective, evidence)

        # narrative takes priority — use_rag just means "also query RAG", not "switch to rag mode"
        # adaptive mode uses grounded summary but with the adaptive graph
        mode = req.mode if req.mode in {"narrative", "rag"} else ("rag" if req.use_rag else req.mode)
        effective_mode = "grounded" if mode == "adaptive" else mode

        if mode in {"rag", "narrative"}:
            rag_query = f"{req.target} {req.objective} {' '.join(req.locations)}"
            rag_hits = self.rag.query(rag_query, top_k=self.settings.rag_max_docs)

        # Build the Evidence State Graph if not already built by the adaptive controller
        if evidence_graph is None:
            from osint_api.services.evidence_graph import EvidenceStateGraph
            evidence_graph = EvidenceStateGraph.from_tool_results(
                target=req.target,
                target_type=req.target_type,
                tool_results=evidence,
                objective=req.objective,
            )
        evidence_lines = evidence_graph.to_evidence_lines()
        rag_lines = self._rag_lines(rag_hits)

        # Phase 4b: calibrated generation — sort evidence by status, inject Q-tier
        # guidance into the objective so the model hedges appropriately.
        try:
            from osint_api.services.calibrated_generation import (
                calibrate_evidence_lines,
                apply_calibration_to_objective,
            )
            evidence_lines, cal_prefix = calibrate_evidence_lines(evidence_lines, evidence_graph)
            calibrated_objective = apply_calibration_to_objective(req.objective, cal_prefix)
        except Exception:
            calibrated_objective = req.objective

        loop = asyncio.get_event_loop()
        if effective_mode == "narrative":
            prompt = self.build_narrative_prompt(req, evidence_lines, rag_lines)
            report = await loop.run_in_executor(
                None, functools.partial(self.model.generate_narrative, prompt)
            )
        else:
            report = await loop.run_in_executor(
                None,
                functools.partial(
                    self.model.generate_grounded_summary,
                    target=req.target,
                    target_type=req.target_type,
                    objective=calibrated_objective,
                    evidence_lines=evidence_lines,
                    rag_lines=rag_lines if effective_mode == "rag" else [],
                ),
            )

        # Entity extraction across all tool evidence
        entities_preview: list[dict] = []
        entity_count = 0
        try:
            from osint_api.services.entity_extractor import extract_from_tool_results
            ent_result = extract_from_tool_results(
                [tr.model_dump() for tr in evidence]
            )
            entity_count = ent_result.entity_count
            entities_preview = [
                {"label": e.label, "value": e.value, "count": e.count, "sources": e.sources}
                for e in ent_result.entities[:30]
            ]
        except Exception:
            pass

        # Append evidence quality summary to the report
        report = report + "\n\n---\n" + evidence_graph.to_report_block()

        # Phase 5: claim decomposition + verification (opt-in via request param)
        verification_dict: dict | None = None
        if getattr(req, "run_verification", False):
            try:
                from osint_api.services.claim_decomposer import get_decomposer
                from osint_api.services.claim_verifier import get_verifier
                decomposition = get_decomposer().decompose(report, req.target)
                vresult = get_verifier().verify(decomposition, evidence_graph)
                verification_dict = vresult.to_dict()
            except Exception as _ve:
                logger.warning("Claim verification failed: %s", _ve)

        return InvestigationResponse(
            target=req.target,
            target_type=req.target_type,
            objective=req.objective,
            mode=mode,
            selected_tools=selected_tools,
            evidence=evidence,
            report=report,
            rag_hits=rag_hits,
            entities=entities_preview,
            entity_count=entity_count,
            claim_graph=evidence_graph.to_dict(),
            verification=verification_dict,
        )