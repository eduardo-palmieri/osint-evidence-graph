from __future__ import annotations

import httpx
from datetime import datetime, timezone

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool


class VirusTotalTool(BaseTool):
    info = ToolInfo(
        name="virustotal",
        description="Queries VirusTotal domain/IP reports.",
        supported_target_types=["domain", "ip", "query"],
        requires_api_key=True,
    )

    async def run(self, target: str, target_type: str = "query", max_results: int = 5, **kwargs) -> ToolResult:
        settings = get_settings()
        result = ToolResult(source=self.info.name, query=target, success=True)
        if not settings.virustotal_api_key:
            result.success = False
            result.errors.append("Missing OSINT_VIRUSTOTAL_API_KEY in environment.")
            return result

        # CVE and username targets are not valid VT lookups — skip early
        if target_type in ("cve", "username", "person", "phone"):
            result.success = True
            result.metadata = {"note": f"VirusTotal does not support {target_type} lookups."}
            return result

        if target_type == "ip":
            endpoint = "ip_addresses"
        else:
            endpoint = "domains"
        url = f"https://www.virustotal.com/api/v3/{endpoint}/{target}"
        headers = {"x-apikey": settings.virustotal_api_key}
        ts = datetime.now(timezone.utc).isoformat()

        try:
            async with httpx.AsyncClient(timeout=settings.http_timeout_seconds) as client:
                resp = await client.get(url, headers=headers)
                resp.raise_for_status()
                data = resp.json().get("data", {})
            attrs = data.get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            summary = (
                f"VirusTotal analysis stats for {target}: malicious={stats.get('malicious', 0)}, "
                f"suspicious={stats.get('suspicious', 0)}, harmless={stats.get('harmless', 0)}."
            )
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type=target_type if target_type in {"domain", "ip"} else "observable",
                summary=summary,
                confidence=0.85,
                title=target,
                timestamp=ts,
                source_url=f"https://www.virustotal.com/gui/search/{target}",
                raw=attrs,
            ))
        except Exception as e:
            result.success = False
            result.errors.append(str(e))
        return result
