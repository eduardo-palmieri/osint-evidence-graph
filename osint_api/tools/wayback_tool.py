"""
Wayback Machine tool — historical website snapshots via the CDX Server API.

Two endpoints:
  CDX API  — paginated index of all captures for a URL
  Availability API — check if a snapshot exists and get the closest one

Free, no authentication required.
Docs: https://github.com/internetarchive/wayback-cdx-server
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_CDX_API = "https://web.archive.org/cdx/search/cdx"
_AVAIL_API = "https://archive.org/wayback/available"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _wayback_url(original_url: str, timestamp: str) -> str:
    return f"https://web.archive.org/web/{timestamp}/{original_url}"


class WaybackTool(BaseTool):
    info = ToolInfo(
        name="wayback",
        description=(
            "Queries the Wayback Machine (archive.org) for historical snapshots of a URL or domain. "
            "Useful for finding deleted pages, past infrastructure, and historical content. "
            "Free, no API key required."
        ),
        supported_target_types=["domain", "query", "ip"],
        requires_api_key=False,
    )

    async def _cdx_search(
        self,
        client: httpx.AsyncClient,
        url: str,
        max_results: int,
    ) -> list[dict[str, Any]]:
        params = {
            "url": url,
            "output": "json",
            "limit": min(max_results, 50),
            "fl": "timestamp,original,statuscode,mimetype",
            "filter": "statuscode:200",
            "collapse": "timestamp:6",   # one result per month
        }
        resp = await client.get(_CDX_API, params=params)
        resp.raise_for_status()
        rows = resp.json()
        if not rows:
            return []
        headers = rows[0]  # first row is column names
        return [dict(zip(headers, row)) for row in rows[1:]]

    async def _availability_check(
        self,
        client: httpx.AsyncClient,
        url: str,
    ) -> dict[str, Any]:
        resp = await client.get(_AVAIL_API, params={"url": url})
        resp.raise_for_status()
        return resp.json()

    async def run(
        self,
        target: str,
        target_type: str = "domain",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        # Ensure target has a scheme for CDX query
        url = target if target.startswith("http") else f"http://{target}"

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                # 1. Check availability (most recent snapshot)
                avail = await self._availability_check(client, url)
                # 2. Get historical snapshots
                snapshots = await self._cdx_search(client, url, max_results)
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="wayback", query=target, success=False,
                    errors=[f"Wayback API error: {exc.response.status_code}"],
                )
            except Exception as exc:
                return ToolResult(source="wayback", query=target, success=False, errors=[str(exc)])

        hits: list[EvidenceHit] = []

        # Most recent snapshot hit
        snapshot_info = avail.get("archived_snapshots", {}).get("closest", {})
        if snapshot_info.get("available"):
            ts = snapshot_info.get("timestamp", "")
            archive_url = snapshot_info.get("url", "")
            date_str = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
            hits.append(EvidenceHit(
                entity=target,
                entity_type="wayback_snapshot",
                title=f"Latest snapshot: {date_str}",
                summary=f"Most recent Wayback Machine snapshot of {target} captured on {date_str}.",
                confidence=0.90,
                source_url=archive_url,
                timestamp=date_str or _utc_now(),
                raw=snapshot_info,
            ))

        # Historical snapshots
        for snap in snapshots[:max_results]:
            ts = snap.get("timestamp", "")
            original = snap.get("original", url)
            mimetype = snap.get("mimetype", "")
            date_str = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
            archive_url = _wayback_url(original, ts)

            summary = (
                f"Wayback Machine snapshot of {target} from {date_str}."
                + (f" Content type: {mimetype}." if mimetype else "")
            )
            hits.append(EvidenceHit(
                entity=target,
                entity_type="wayback_snapshot",
                title=f"Snapshot: {date_str}",
                summary=summary,
                confidence=0.80,
                source_url=archive_url,
                timestamp=date_str or _utc_now(),
                raw=snap,
            ))

        # Deduplicate by source_url
        seen_urls: set[str] = set()
        deduped: list[EvidenceHit] = []
        for h in hits:
            if h.source_url not in seen_urls:
                seen_urls.add(h.source_url or "")
                deduped.append(h)

        return ToolResult(
            source="wayback",
            query=target,
            success=True,
            hits=deduped[:max_results],
            metadata={
                "available": snapshot_info.get("available", False),
                "total_snapshots_found": len(snapshots),
            },
        )
