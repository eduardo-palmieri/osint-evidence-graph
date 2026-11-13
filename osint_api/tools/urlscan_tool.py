"""
URLScan.io — passive web scan search for domains and IPs.
No API key required for search. https://urlscan.io
Returns scan results: URLs, page titles, IPs, technologies, screenshots.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://urlscan.io/api/v1/search/"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)
_HEADERS = {"User-Agent": "OSINT-Research-Tool/1.0"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class URLScanTool(BaseTool):
    info = ToolInfo(
        name="urlscan",
        description=(
            "URLScan.io — passive search of web scan results for domains and IPs. "
            "Returns URLs, page info, tech stack, and screenshots. No API key required."
        ),
        supported_target_types=["domain", "ip", "url"],
        requires_api_key=False,
    )

    async def run(
        self, target: str, target_type: str = "domain",
        max_results: int = 10, **kwargs: Any
    ) -> ToolResult:
        if target_type == "ip":
            q = f"page.ip:{target}"
        elif target_type == "url":
            q = f"page.url:{target}"
        else:
            q = f"page.domain:{target}"

        async with httpx.AsyncClient(timeout=_TIMEOUT, headers=_HEADERS) as client:
            try:
                resp = await client.get(_BASE, params={"q": q, "size": min(max_results, 10)})
                if resp.status_code == 429:
                    return ToolResult(source="urlscan", query=target, success=True, hits=[],
                                      metadata={"note": "URLScan.io rate limit reached."})
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="urlscan", query=target, success=False,
                                  errors=[f"URLScan HTTP {exc.response.status_code}"])
            except Exception as exc:
                return ToolResult(source="urlscan", query=target, success=False,
                                  errors=[f"URLScan error: {exc}"])

        results = data.get("results") or []
        if not results:
            return ToolResult(source="urlscan", query=target, success=True, hits=[],
                              metadata={"note": "No URLScan results found."})

        hits: list[EvidenceHit] = []
        for r in results[:max_results]:
            task   = r.get("task") or {}
            page   = r.get("page") or {}
            stats  = r.get("stats") or {}

            url        = task.get("url", "")
            scan_time  = task.get("time", _utc_now())
            page_title = page.get("title", "")
            page_ip    = page.get("ip", "")
            page_country = page.get("country", "")
            server     = page.get("server", "")
            status     = page.get("status", "")
            screenshot = r.get("screenshot", "")
            uuid_      = r.get("_id") or task.get("uuid", "")

            parts = []
            if url:
                parts.append(f"URL: {url}")
            if page_title:
                parts.append(f"Title: {page_title[:80]}")
            if page_ip:
                parts.append(f"IP: {page_ip}")
            if server:
                parts.append(f"Server: {server}")
            if status:
                parts.append(f"HTTP status: {status}")
            if page_country:
                parts.append(f"Country: {page_country}")

            scan_url = f"https://urlscan.io/result/{uuid_}/" if uuid_ else "https://urlscan.io"

            hits.append(EvidenceHit(
                entity=url or target,
                entity_type="url_scan",
                title=page_title or url or target,
                summary=". ".join(parts),
                confidence=0.80,
                source_url=scan_url,
                timestamp=scan_time,
                raw=r,
            ))

        return ToolResult(
            source="urlscan", query=target, success=True, hits=hits,
            metadata={"total": data.get("total", len(results))},
        )
