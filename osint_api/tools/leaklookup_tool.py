"""
Leak-Lookup tool — breach database search.
Free tier available at https://leak-lookup.com/api
Supports: email, username, IP, domain, password hash lookups.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://leak-lookup.com/api/search"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class LeakLookupTool(BaseTool):
    info = ToolInfo(
        name="leaklookup",
        description=(
            "Searches the Leak-Lookup breach database for exposed emails, usernames, IPs, "
            "and domains. Free tier available at https://leak-lookup.com/api"
        ),
        supported_target_types=["email", "username", "ip", "domain"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "email",
        max_results: int = 10, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "leaklookup_api_key", None)
        if not api_key:
            return ToolResult(
                source="leaklookup", query=target, success=False,
                errors=["OSINT_LEAKLOOKUP_API_KEY not set. Get free key at https://leak-lookup.com/api"],
            )

        type_map = {
            "email":    "email_address",
            "username": "username",
            "ip":       "ip_address",
            "domain":   "domain",
        }
        search_type = type_map.get(target_type, "email_address")

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.post(
                    _BASE,
                    data={"key": api_key, "type": search_type, "query": target},
                )
                resp.raise_for_status()
                data = resp.json()
            except Exception as exc:
                return ToolResult(source="leaklookup", query=target, success=False,
                                  errors=[f"Leak-Lookup error: {exc}"])

        error_val = data.get("error")
        message_val = data.get("message", "")
        # API returns "false" (string) when there is no error — treat that as OK
        if error_val and str(error_val).lower() not in ("false", "0", "none", "null"):
            msg = str(message_val) if message_val else str(error_val)
            if "LIMIT" in msg.upper() or "RATE" in msg.upper():
                return ToolResult(source="leaklookup", query=target, success=True, hits=[],
                                  metadata={"note": f"Leak-Lookup rate limit reached: {msg}"})
            return ToolResult(
                source="leaklookup", query=target, success=False,
                errors=[f"Leak-Lookup API error: {msg}"],
            )

        message = message_val if message_val else data.get("message", {})
        # API returns false (bool/string) when no results
        if not message or message in (False, "false", "[]", [], "REQUEST LIMIT REACHED"):
            return ToolResult(
                source="leaklookup", query=target, success=True, hits=[],
                metadata={"note": "No breaches found in Leak-Lookup."},
            )

        hits: list[EvidenceHit] = []
        sources = message if isinstance(message, dict) else {}
        for breach_name, records in sources.items():
            if len(hits) >= max_results:
                break
            count = len(records) if isinstance(records, list) else 1
            hits.append(EvidenceHit(
                entity=target,
                entity_type="breach",
                title=f"Breach: {breach_name}",
                summary=f"{target} found in '{breach_name}' breach. Records exposed: {count}.",
                confidence=0.88,
                source_url="https://leak-lookup.com",
                timestamp=_utc_now(),
                raw={"breach": breach_name, "record_count": count},
            ))

        return ToolResult(
            source="leaklookup", query=target, success=True, hits=hits,
            metadata={"total_breaches": len(sources)},
        )
