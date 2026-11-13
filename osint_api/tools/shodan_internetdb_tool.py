"""
Shodan InternetDB — fast, keyless IP enrichment.
Returns open ports, CPEs, hostnames, tags, and known CVEs for any IP.
No API key required. https://internetdb.shodan.io
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://internetdb.shodan.io"
_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ShodanInternetDBTool(BaseTool):
    info = ToolInfo(
        name="shodan_internetdb",
        description=(
            "Shodan InternetDB — keyless fast IP lookup: open ports, CPEs, hostnames, "
            "tags, and known CVEs. No API key required."
        ),
        supported_target_types=["ip"],
        requires_api_key=False,
    )

    async def run(
        self, target: str, target_type: str = "ip",
        max_results: int = 1, **kwargs: Any
    ) -> ToolResult:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/{target}")
                if resp.status_code == 404:
                    return ToolResult(source="shodan_internetdb", query=target, success=True, hits=[],
                                      metadata={"note": "No InternetDB record found for this IP."})
                if resp.status_code == 429:
                    return ToolResult(source="shodan_internetdb", query=target, success=True, hits=[],
                                      metadata={"note": "Shodan InternetDB rate limit reached."})
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="shodan_internetdb", query=target, success=False,
                                  errors=[f"Shodan InternetDB HTTP {exc.response.status_code}"])
            except Exception as exc:
                return ToolResult(source="shodan_internetdb", query=target, success=False,
                                  errors=[f"Shodan InternetDB error: {exc}"])

        ports     = data.get("ports") or []
        cpes      = data.get("cpes") or []
        hostnames = data.get("hostnames") or []
        tags      = data.get("tags") or []
        vulns     = data.get("vulns") or []

        if not ports and not vulns and not hostnames:
            return ToolResult(source="shodan_internetdb", query=target, success=True, hits=[],
                              metadata={"note": "InternetDB: no open ports or vulns found."})

        parts = []
        if ports:
            parts.append(f"Open ports: {', '.join(str(p) for p in ports[:10])}")
        if hostnames:
            parts.append(f"Hostnames: {', '.join(hostnames[:5])}")
        if cpes:
            parts.append(f"CPEs: {', '.join(cpes[:5])}")
        if tags:
            parts.append(f"Tags: {', '.join(tags[:5])}")
        if vulns:
            parts.append(f"Known CVEs: {', '.join(vulns[:10])}")

        confidence = 0.9 if vulns else 0.85

        hit = EvidenceHit(
            entity=target,
            entity_type="ip",
            title=f"Shodan InternetDB: {target}",
            summary=". ".join(parts),
            confidence=confidence,
            source_url=f"https://www.shodan.io/host/{target}",
            timestamp=_utc_now(),
            raw=data,
        )

        return ToolResult(
            source="shodan_internetdb", query=target, success=True, hits=[hit],
            metadata={"ports": ports, "vulns": vulns},
        )
