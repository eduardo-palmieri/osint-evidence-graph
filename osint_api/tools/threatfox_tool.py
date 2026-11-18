"""
ThreatFox (abuse.ch) — IOC database for malware indicators.
Requires a free API key from https://auth.abuse.ch/
Supports IP, domain, email, and file hash lookups.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://threatfox-api.abuse.ch/api/v1/"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_headers(api_key: str | None) -> dict[str, str]:
    h = {
        "User-Agent": "OSINT-Research-Tool/1.0 (open-source; research use)",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if api_key:
        h["Auth-Key"] = api_key
    return h


class ThreatFoxTool(BaseTool):
    info = ToolInfo(
        name="threatfox",
        description=(
            "ThreatFox (abuse.ch) — IOC database: malware indicators for IPs, domains, "
            "emails, and file hashes. Requires OSINT_ABUSECH_API_KEY (free at auth.abuse.ch)."
        ),
        supported_target_types=["ip", "domain", "email", "hash"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "ip",
        max_results: int = 10, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "abusech_api_key", None)
        if not api_key:
            return ToolResult(
                source="threatfox", query=target, success=False,
                errors=["ThreatFox requires OSINT_ABUSECH_API_KEY. Register free at https://auth.abuse.ch/"],
            )

        payload = {"query": "search_ioc", "search_term": target}

        async with httpx.AsyncClient(timeout=_TIMEOUT, headers=_build_headers(api_key)) as client:
            try:
                resp = await client.post(_BASE, json=payload)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="threatfox", query=target, success=False,
                                  errors=[f"ThreatFox HTTP {exc.response.status_code}"])
            except Exception as exc:
                return ToolResult(source="threatfox", query=target, success=False,
                                  errors=[f"ThreatFox error: {exc}"])

        query_status = data.get("query_status", "")
        if query_status == "no_result":
            return ToolResult(source="threatfox", query=target, success=True, hits=[],
                              metadata={"note": "No ThreatFox IOC records found."})

        iocs = data.get("data") or []
        if not iocs:
            return ToolResult(source="threatfox", query=target, success=True, hits=[],
                              metadata={"note": "No ThreatFox IOC records found."})

        hits: list[EvidenceHit] = []
        for ioc in iocs[:max_results]:
            ioc_val      = ioc.get("ioc", target)
            ioc_type     = ioc.get("ioc_type", "")
            threat_type  = ioc.get("threat_type", "")
            malware      = ioc.get("malware", "") or ioc.get("malware_printable", "")
            confidence   = ioc.get("confidence_level", 50)
            tags         = ioc.get("tags") or []
            reporter     = ioc.get("reporter", "")
            first_seen   = ioc.get("first_seen", _utc_now())
            last_seen    = ioc.get("last_seen", first_seen)
            reference    = ioc.get("reference", "")

            parts = []
            if threat_type:
                parts.append(f"Threat type: {threat_type}")
            if malware:
                parts.append(f"Malware: {malware}")
            if ioc_type:
                parts.append(f"IOC type: {ioc_type}")
            if confidence:
                parts.append(f"Confidence: {confidence}%")
            if tags:
                parts.append(f"Tags: {', '.join(tags[:5])}")
            if reporter:
                parts.append(f"Reporter: {reporter}")
            if last_seen:
                parts.append(f"Last seen: {last_seen}")

            hits.append(EvidenceHit(
                entity=ioc_val,
                entity_type="ioc",
                title=f"ThreatFox IOC: {malware or threat_type or ioc_type}",
                summary=". ".join(parts),
                confidence=0.86,
                source_url=reference or f"https://threatfox.abuse.ch/ioc/{ioc.get('id', '')}",
                timestamp=first_seen,
                raw=ioc,
            ))

        return ToolResult(
            source="threatfox", query=target, success=True, hits=hits,
            metadata={"total_iocs": len(iocs)},
        )
