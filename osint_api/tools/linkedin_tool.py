"""
Real-Time LinkedIn Scraper API (RockApis via RapidAPI) — profile, company, posts.
Requires OSINT_RAPIDAPI_KEY.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://linkedin-data-api.p.rapidapi.com"
_HOST    = "linkedin-data-api.p.rapidapi.com"
_TIMEOUT = httpx.Timeout(25.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(key: str) -> dict:
    return {
        "X-RapidAPI-Key":  key,
        "X-RapidAPI-Host": _HOST,
        "Accept": "application/json",
    }


class LinkedInTool(BaseTool):
    info = ToolInfo(
        name="linkedin",
        description=(
            "Real-Time LinkedIn Scraper — retrieves LinkedIn profiles, work history, "
            "education, skills, and company pages. "
            "Requires OSINT_RAPIDAPI_KEY (RockApis via RapidAPI)."
        ),
        supported_target_types=["person", "username", "org", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "person",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        key = self.settings.rapidapi_key
        if not key:
            result.success = False
            result.errors.append("OSINT_RAPIDAPI_KEY not set.")
            return result

        hdrs = _headers(key)

        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, headers=hdrs) as client:
                # Search for profiles/companies first
                search_resp = await client.get(
                    f"{_BASE}/search-people",
                    params={"keywords": target, "start": "0"},
                )
                if search_resp.status_code == 404:
                    result.metadata = {"note": "No LinkedIn results found."}
                    return result
                search_resp.raise_for_status()
                search_data = search_resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"LinkedIn HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"LinkedIn error: {exc}")
            return result

        items = []
        if isinstance(search_data, list):
            items = search_data
        elif isinstance(search_data, dict):
            items = (
                search_data.get("items") or search_data.get("results") or
                search_data.get("data") or search_data.get("people") or []
            )

        if not items:
            result.metadata = {"note": "No LinkedIn profiles found."}
            return result

        for item in items[:max_results]:
            name        = item.get("fullName") or item.get("name") or item.get("firstName", "") + " " + item.get("lastName", "")
            headline    = item.get("headline") or item.get("title") or ""
            location    = item.get("location") or item.get("geoRegion") or ""
            company     = item.get("currentCompany") or item.get("company") or ""
            profile_url = item.get("profileURL") or item.get("url") or item.get("linkedinUrl") or ""
            summary_txt = item.get("summary") or item.get("about") or ""

            parts = [f"Name: {name.strip()}"]
            if headline:
                parts.append(f"Headline: {headline}")
            if company:
                parts.append(f"Company: {company}")
            if location:
                parts.append(f"Location: {location}")
            if summary_txt:
                parts.append(f"About: {summary_txt[:120]}")
            if profile_url:
                parts.append(f"Profile: {profile_url}")

            result.hits.append(EvidenceHit(
                entity=name.strip() or target,
                entity_type="person",
                title=f"LinkedIn: {name.strip() or target}",
                summary=" | ".join(parts),
                confidence=0.85,
                source_url=profile_url or "https://www.linkedin.com",
                timestamp=ts,
                raw=item,
            ))

        result.metadata = {"total_found": len(items)}
        return result
