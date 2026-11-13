"""
Wayback Machine URL discovery tool.

Different from wayback_tool (which gets snapshot metadata):
this discovers ALL archived URLs ever captured for a domain,
revealing old endpoints, hidden paths, and removed content.

API: GET https://web.archive.org/cdx/search/cdx
     ?url={domain}/*&output=json&fl=original&collapse=urlkey&limit={limit}
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_CDX = "https://web.archive.org/cdx/search/cdx"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class WaybackURLsTool(BaseTool):
    info = ToolInfo(
        name="wayback_urls",
        description=(
            "Discovers all URLs ever archived for a domain in the Wayback Machine. "
            "Reveals old endpoints, admin paths, and removed content. Free, no key."
        ),
        supported_target_types=["domain", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 100, **kwargs: Any) -> ToolResult:
        domain = target.lstrip("*.").strip()
        if domain.startswith("http"):
            domain = urlparse(domain).netloc

        params = {
            "url": f"{domain}/*",
            "output": "json",
            "fl": "original,timestamp,statuscode",
            "collapse": "urlkey",
            "limit": min(max_results, 500),
            "filter": "statuscode:200",
        }

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(_CDX, params=params)
                resp.raise_for_status()
                rows = resp.json()
            except Exception as exc:
                return ToolResult(source="wayback_urls", query=target,
                                  success=False, errors=[str(exc)])

        if not rows or len(rows) < 2:
            return ToolResult(source="wayback_urls", query=target,
                              success=True, hits=[],
                              metadata={"note": "No archived URLs found."})

        headers = rows[0]
        records = [dict(zip(headers, r)) for r in rows[1:]]

        # Group by path pattern for summary
        paths = [urlparse(r.get("original", "")).path for r in records]
        path_counter = Counter(p.split("/")[1] if "/" in p else p for p in paths)
        top_dirs = [d for d, _ in path_counter.most_common(10) if d]

        urls = [r.get("original", "") for r in records[:max_results]]
        summary = (
            f"Wayback Machine URL discovery for {domain}: "
            f"{len(records)} unique URLs found. "
            f"Top directories: {', '.join(top_dirs[:8])}."
        )

        return ToolResult(
            source="wayback_urls", query=target, success=True,
            hits=[EvidenceHit(
                entity=domain, entity_type="archived_urls",
                title=f"Wayback URLs: {domain} ({len(records)} URLs)",
                summary=summary, confidence=0.85,
                source_url=f"https://web.archive.org/web/*/{domain}/*",
                timestamp=_utc_now(),
                raw={"urls": urls[:50], "total": len(records), "top_dirs": top_dirs},
            )],
            metadata={"total_urls": len(records), "sample_urls": urls[:20],
                      "top_dirs": top_dirs},
        )
