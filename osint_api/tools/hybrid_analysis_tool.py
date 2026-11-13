"""
Hybrid Analysis tool — malware sandbox report lookup.

Endpoints used:
  POST /api/v2/search/hash          — look up by file hash (MD5/SHA1/SHA256)
  POST /api/v2/search/terms         — search by filename, tag, domain, IP, etc.
  GET  /api/v2/overview/{sha256}    — full overview (verdict, AV hits, network, MITRE)

Auth: api-key header
Docs: https://www.hybrid-analysis.com/docs/api/v2
Rate: 200 req/min (API key required)
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://hybrid-analysis.com/api/v2"   # www. redirects to this; use directly to avoid POST→GET redirect
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

_VERDICT_CONFIDENCE = {"malicious": 0.95, "suspicious": 0.70, "no specific threat": 0.40, "unknown": 0.30}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(api_key: str) -> dict[str, str]:
    return {
        "api-key": api_key,
        "User-Agent": "OSINT-LLM/0.2 Falcon Sandbox",
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
    }


def _is_hash(value: str) -> bool:
    return bool(_MD5_RE.match(value) or _SHA1_RE.match(value) or _SHA256_RE.match(value))


class HybridAnalysisTool(BaseTool):
    info = ToolInfo(
        name="hybrid_analysis",
        description=(
            "Queries Hybrid Analysis (Falcon Sandbox) for malware reports. "
            "Supports file hash lookups (MD5/SHA1/SHA256), domain, IP, filename, and tag searches. "
            "Returns verdict, AV detections, MITRE ATT&CK mappings, and network indicators."
        ),
        supported_target_types=["query", "ip", "domain", "cve"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def _hash_lookup(
        self,
        client: httpx.AsyncClient,
        hash_value: str,
        api_key: str,
    ) -> list[dict[str, Any]]:
        # /search/hash deprecated in API v2.35 — use /overview/{sha256} for SHA256
        # For MD5/SHA1 fall back to search/terms with hash field
        if _SHA256_RE.match(hash_value):
            resp = await client.get(
                f"{_BASE}/overview/{hash_value}",
                headers=_headers(api_key),
            )
            if resp.status_code == 404:
                return []
            resp.raise_for_status()
            data = resp.json()
            return [data] if data else []
        # MD5 / SHA1 — search/terms approach
        resp = await client.post(
            f"{_BASE}/search/terms",
            headers={**_headers(api_key), "Content-Type": "application/x-www-form-urlencoded"},
            data={"filename": hash_value, "limit": "5"},
        )
        resp.raise_for_status()
        data = resp.json()
        return data.get("result", []) if isinstance(data, dict) else data or []

    async def _term_search(
        self,
        client: httpx.AsyncClient,
        target: str,
        target_type: str,
        api_key: str,
        max_results: int,
    ) -> list[dict[str, Any]]:
        field_map = {
            "domain": "domain",
            "ip": "host",
            "cve": "tag",
            "query": "tag",
        }
        field = field_map.get(target_type, "tag")
        # Truncate to 64 chars to stay within API limits
        search_value = target[:64]
        # Hybrid Analysis /search/terms does not accept 'limit' for tag searches
        payload: dict[str, str] = {field: search_value}
        if field not in ("tag",):
            payload["limit"] = str(min(max_results, 10))
        resp = await client.post(
            f"{_BASE}/search/terms",
            headers={**_headers(api_key), "Content-Type": "application/x-www-form-urlencoded"},
            data=payload,
        )
        resp.raise_for_status()
        data = resp.json()
        return data.get("result", []) if isinstance(data, dict) else data or []

    def _make_hit(self, report: dict[str, Any], query: str) -> EvidenceHit:
        sha256 = report.get("sha256", "")
        verdict = (report.get("verdict") or "unknown").lower()
        threat_name = report.get("threat_score_verbose") or report.get("classification_tags", [])
        av_detect = report.get("av_detect", 0)
        threat_score = report.get("threat_score", 0)
        environment = report.get("environment_description", "")
        submit_name = report.get("submit_name", "")
        analysis_time = (report.get("analysis_start_time") or "")[:10]
        mitre = [t.get("technique", "") for t in (report.get("mitre_attcks") or [])[:5]]
        file_type = report.get("type_short", "")

        if isinstance(threat_name, list):
            threat_name = ", ".join(threat_name[:3])

        summary_parts = [
            f"Hybrid Analysis report for {submit_name or sha256[:16]}.",
            f"Verdict: {verdict.upper()}.",
            f"Threat score: {threat_score}/100." if threat_score else None,
            f"AV detections: {av_detect}%." if av_detect else None,
            f"File type: {file_type}." if file_type else None,
            f"Environment: {environment}." if environment else None,
            f"Threat: {threat_name}." if threat_name else None,
            f"MITRE techniques: {', '.join(mitre)}." if mitre else None,
            f"Analysed: {analysis_time}." if analysis_time else None,
        ]
        summary = " ".join(p for p in summary_parts if p)

        confidence = _VERDICT_CONFIDENCE.get(verdict, 0.40)

        return EvidenceHit(
            entity=sha256 or query,
            entity_type="malware_report",
            title=submit_name or sha256[:20],
            summary=summary,
            confidence=confidence,
            source_url=f"https://www.hybrid-analysis.com/sample/{sha256}" if sha256 else None,
            timestamp=analysis_time or _utc_now(),
            raw=report,
        )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        api_key = self.settings.hybrid_analysis_api_key
        if not api_key:
            return ToolResult(
                source="hybrid_analysis", query=target, success=False,
                errors=["OSINT_HYBRID_ANALYSIS_API_KEY not set. Register at https://www.hybrid-analysis.com/my-account?tab=api-key"],
            )

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                if _is_hash(target):
                    reports = await self._hash_lookup(client, target, api_key)
                else:
                    reports = await self._term_search(client, target, target_type, api_key, max_results)
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="hybrid_analysis", query=target, success=False,
                    errors=[f"Hybrid Analysis API error: {exc.response.status_code} {exc.response.text[:300]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="hybrid_analysis", query=target, success=False,
                    errors=[str(exc)],
                )

        hits = [self._make_hit(r, target) for r in (reports or [])[:max_results]]
        return ToolResult(
            source="hybrid_analysis",
            query=target,
            success=True,
            hits=hits,
            metadata={"total": len(reports or [])},
        )
