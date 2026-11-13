"""
OpenSanctions — comprehensive global sanctions + PEP database.
Aggregates 200+ lists: OFAC, EU, UN, UK, Interpol, oligarch trackers, PEP databases.
Free REST API for non-commercial use. No API key required.
https://www.opensanctions.org/api/
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://api.opensanctions.org"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)
_HEADERS = {
    "User-Agent": "OSINT-Research-Tool/1.0",
    "Accept": "application/json",
}

_SCHEMA_MAP = {
    "person": "Person",
    "org":    "Organization",
    "query":  None,  # search all schemas
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class OpenSanctionsTool(BaseTool):
    info = ToolInfo(
        name="opensanctions",
        description=(
            "OpenSanctions — searches 200+ global sanctions lists, PEP databases, "
            "crime watchlists, and oligarch trackers. Far more comprehensive than OFAC alone. "
            "Covers EU, UN, UK, Australia, Interpol, and many more. Free, no API key."
        ),
        supported_target_types=["person", "org", "query"],
        requires_api_key=False,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "person",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        # Build headers — include API key if configured
        headers = {**_HEADERS}
        api_key = getattr(self.settings, "opensanctions_api_key", None)
        if api_key:
            headers["Authorization"] = f"ApiKey {api_key}"

        params: dict[str, Any] = {
            "q":     target,
            "limit": min(max_results, 10),
        }
        schema = _SCHEMA_MAP.get(target_type)
        if schema:
            params["schema"] = schema

        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, headers=headers) as client:
                resp = await client.get(f"{_BASE}/search/default", params=params)
                if resp.status_code == 401:
                    # OpenSanctions now requires a free API key for /search
                    # Register at https://www.opensanctions.org/api/ → "Get API Key"
                    result.success = False
                    result.errors.append(
                        "OpenSanctions requires a free API key. "
                        "Register at https://www.opensanctions.org/api/ and add "
                        "OSINT_OPENSANCTIONS_API_KEY to .env"
                    )
                    return result
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"OpenSanctions HTTP {exc.response.status_code}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"OpenSanctions error: {exc}")
            return result

        entities = data.get("results") or []
        total    = (data.get("total") or {}).get("value", 0)

        if not entities:
            result.metadata = {"note": "No OpenSanctions matches found.", "total": total}
            return result

        for ent in entities[:max_results]:
            caption   = ent.get("caption", target)
            schema    = ent.get("schema", "")
            datasets  = ent.get("datasets") or []
            score     = ent.get("score", 0.0)
            props     = ent.get("properties") or {}
            ent_id    = ent.get("id", "")

            # Extract key properties
            names        = props.get("name") or [caption]
            dob_list     = props.get("birthDate") or []
            nationality  = props.get("nationality") or props.get("country") or []
            position     = props.get("position") or []
            aliases      = props.get("alias") or []
            sanction_prog = props.get("program") or []

            parts = [f"Schema: {schema}"] if schema else []
            if datasets:
                parts.append(f"Lists: {', '.join(datasets[:5])}")
            if dob_list:
                parts.append(f"DOB: {dob_list[0]}")
            if nationality:
                parts.append(f"Nationality: {', '.join(nationality[:3])}")
            if position:
                parts.append(f"Position: {', '.join(position[:2])}")
            if aliases:
                parts.append(f"Aliases: {', '.join(aliases[:3])}")
            if sanction_prog:
                parts.append(f"Programs: {', '.join(sanction_prog[:3])}")
            parts.append(f"Relevance score: {score:.2f}")

            # Confidence scales with API relevance score (max 1.0)
            confidence = min(0.95, 0.65 + score * 0.3)

            result.hits.append(EvidenceHit(
                entity=caption,
                entity_type=target_type,
                title=f"OpenSanctions: {caption} — {', '.join(datasets[:2]) if datasets else schema}",
                summary=" | ".join(parts),
                confidence=confidence,
                source_url=f"https://www.opensanctions.org/entities/{ent_id}/",
                timestamp=ts,
                raw=ent,
            ))

        result.metadata = {
            "total_matches": total,
            "datasets_searched": "200+ global lists",
        }
        return result
