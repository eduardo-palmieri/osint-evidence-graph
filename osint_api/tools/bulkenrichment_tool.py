"""
Bulk Data Enrichment API (EZ via RapidAPI) — enrich email/phone/name with company,
social profiles, and demographics from public sources.
Requires OSINT_RAPIDAPI_KEY.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://bulk-data-enrichment.p.rapidapi.com"
_HOST    = "bulk-data-enrichment.p.rapidapi.com"
_TIMEOUT = httpx.Timeout(25.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(key: str) -> dict:
    return {
        "X-RapidAPI-Key":  key,
        "X-RapidAPI-Host": _HOST,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }


class BulkEnrichmentTool(BaseTool):
    info = ToolInfo(
        name="bulkenrichment",
        description=(
            "Bulk Data Enrichment API — enriches email, phone, or person name with "
            "company info, social profiles, and demographics from public data sources. "
            "Requires OSINT_RAPIDAPI_KEY."
        ),
        supported_target_types=["email", "person", "phone", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "email",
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

        # Build payload based on target_type
        if target_type == "email" or "@" in target:
            payload = {"email": target}
        elif target_type == "phone":
            payload = {"phone": target}
        else:
            # name or query
            parts = target.split()
            payload = {
                "firstName": parts[0] if parts else target,
                "lastName":  parts[-1] if len(parts) > 1 else "",
                "fullName":  target,
            }

        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, headers=hdrs) as client:
                resp = await client.post(
                    f"{_BASE}/enrich",
                    json=payload,
                )
                if resp.status_code == 404:
                    result.metadata = {"note": "No enrichment data found."}
                    return result
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"BulkEnrichment HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"BulkEnrichment error: {exc}")
            return result

        person = {}
        if isinstance(data, dict):
            person = data.get("data") or data.get("person") or data.get("result") or data
        elif isinstance(data, list) and data:
            person = data[0]

        if not person:
            result.metadata = {"note": "No enrichment data returned."}
            return result

        name       = person.get("fullName") or person.get("name") or target
        email      = person.get("email") or ""
        phone      = person.get("phone") or person.get("phoneNumber") or ""
        company    = person.get("company") or person.get("organization") or ""
        title      = person.get("title") or person.get("jobTitle") or ""
        location   = person.get("location") or person.get("city") or ""
        linkedin   = person.get("linkedin") or person.get("linkedinUrl") or ""
        twitter    = person.get("twitter") or person.get("twitterUrl") or ""
        bio        = person.get("bio") or person.get("summary") or ""

        parts = [f"Name: {name}"]
        if email:
            parts.append(f"Email: {email}")
        if phone:
            parts.append(f"Phone: {phone}")
        if company:
            parts.append(f"Company: {company}")
        if title:
            parts.append(f"Title: {title}")
        if location:
            parts.append(f"Location: {location}")
        if linkedin:
            parts.append(f"LinkedIn: {linkedin}")
        if twitter:
            parts.append(f"Twitter: {twitter}")
        if bio:
            parts.append(f"Bio: {bio[:120]}")

        result.hits.append(EvidenceHit(
            entity=name,
            entity_type="person",
            title=f"Enrichment: {name}",
            summary=" | ".join(parts),
            confidence=0.78,
            source_url="https://rapidapi.com/ez-tools/api/bulk-data-enrichment",
            timestamp=ts,
            raw=person,
        ))

        result.metadata = {"enrichment_source": "EZ Bulk Data Enrichment"}
        return result
