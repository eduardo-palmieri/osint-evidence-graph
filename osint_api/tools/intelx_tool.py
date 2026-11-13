"""
Intelligence X (IntelX) tool — search across dark web, paste sites, leaked datasets,
historical WHOIS, and social media archives.

IntelX search is two-step:
  1. POST /intelligent/search          → returns search_id
  2. GET  /intelligent/search/result   → poll for results

Auth: x-key header
Docs: https://intelx.io/product?tab=api
Endpoint: https://2.intelx.io
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://2.intelx.io"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
_POLL_INTERVAL = 2.0   # seconds between result polls
_MAX_POLLS = 5

# IntelX media type labels (partial — most common)
_MEDIA_LABELS = {
    0: "unknown",
    1: "paste",
    2: "paste_url",
    3: "forum",
    5: "darknet",
    7: "whois",
    8: "usenet",
    9: "leaked_credentials",
    11: "pdf_document",
    15: "social_media",
    19: "darkweb_forum",
    21: "telegram",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(api_key: str) -> dict[str, str]:
    return {"x-key": api_key, "Accept": "application/json"}


class IntelXTool(BaseTool):
    info = ToolInfo(
        name="intelx",
        description=(
            "Searches Intelligence X for leaked credentials, dark web mentions, paste sites, "
            "historical WHOIS, and social media archives. "
            "High-value for breach investigation and dark web monitoring."
        ),
        supported_target_types=["query", "email", "domain", "ip", "username", "person"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def _start_search(
        self, client: httpx.AsyncClient, term: str, api_key: str, max_results: int
    ) -> str | None:
        body = {
            "term": term,
            "maxresults": min(max_results, 10),
            "media": 0,        # 0 = all media types
            "sort": 2,         # 2 = most relevant
            "terminate": [],
        }
        resp = await client.post(
            f"{_BASE}/intelligent/search",
            headers=_headers(api_key),
            json=body,
        )
        resp.raise_for_status()
        return resp.json().get("id")

    async def _fetch_results(
        self, client: httpx.AsyncClient, search_id: str, api_key: str, max_results: int
    ) -> list[dict[str, Any]]:
        params = {"id": search_id, "limit": min(max_results, 10), "offset": 0}
        for _ in range(_MAX_POLLS):
            resp = await client.get(
                f"{_BASE}/intelligent/search/result",
                headers=_headers(api_key),
                params=params,
            )
            resp.raise_for_status()
            data = resp.json()
            records = data.get("records", [])
            status = data.get("status", 0)
            if records or status == 1:  # 1 = search complete
                return records
            await asyncio.sleep(_POLL_INTERVAL)
        return []

    def _make_hit(self, record: dict[str, Any], query: str) -> EvidenceHit:
        name = record.get("name", "")
        system_id = record.get("systemid", "")
        media_type = record.get("type", 0)
        media_label = _MEDIA_LABELS.get(media_type, f"type_{media_type}")
        date = (record.get("date") or _utc_now())[:10]
        added = (record.get("added") or "")[:10]
        bucket = record.get("bucket", "")
        tags = record.get("tags") or []
        score = record.get("score", 0)

        summary = (
            f"IntelX record: {name or system_id}. "
            f"Type: {media_label}. "
            f"Relevance score: {score}. "
            + (f"Tags: {', '.join(str(t) for t in tags[:5])}. " if tags else "")
            + (f"Date: {date}." if date else "")
        )

        return EvidenceHit(
            entity=query,
            entity_type=f"intelx_{media_label}",
            title=name or media_label,
            summary=summary.strip(),
            confidence=min(0.50 + (score or 0) / 200, 0.95),
            source_url=(
                f"https://intelx.io/?did={system_id}"
                if system_id else None
            ),
            timestamp=date or _utc_now(),
            raw=record,
        )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        api_key = self.settings.intelx_api_key
        if not api_key:
            return ToolResult(
                source="intelx", query=target, success=False,
                errors=["OSINT_INTELX_API_KEY not set. Register at https://intelx.io/account?tab=developer"],
            )

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                search_id = await self._start_search(client, target, api_key, max_results)
                if not search_id:
                    return ToolResult(
                        source="intelx", query=target, success=False,
                        errors=["IntelX did not return a search ID."],
                    )
                records = await self._fetch_results(client, search_id, api_key, max_results)
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="intelx", query=target, success=False,
                    errors=[f"IntelX API error: {exc.response.status_code} {exc.response.text[:300]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="intelx", query=target, success=False,
                    errors=[str(exc)],
                )

        hits = [self._make_hit(r, target) for r in records[:max_results]]
        return ToolResult(
            source="intelx",
            query=target,
            success=True,
            hits=hits,
            metadata={"search_id": search_id, "total": len(records)},
        )
