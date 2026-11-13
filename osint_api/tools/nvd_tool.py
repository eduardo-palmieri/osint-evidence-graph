from __future__ import annotations

import httpx
from datetime import datetime, timezone

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool


class NVDTool(BaseTool):
    info = ToolInfo(
        name="nvd",
        description="Queries the NVD CVE API for vulnerability information.",
        supported_target_types=["query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "query", max_results: int = 5, **kwargs) -> ToolResult:
        settings = get_settings()
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = datetime.now(timezone.utc).isoformat()
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {"keywordSearch": target, "resultsPerPage": max_results}
        try:
            async with httpx.AsyncClient(timeout=settings.http_timeout_seconds) as client:
                resp = await client.get(url, params=params)
                resp.raise_for_status()
                data = resp.json()
            for item in data.get("vulnerabilities", [])[:max_results]:
                cve = item.get("cve", {})
                cve_id = cve.get("id", "unknown")
                descs = cve.get("descriptions", [])
                desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                result.hits.append(EvidenceHit(
                    entity=cve_id,
                    entity_type="cve",
                    summary=desc[:500] or f"NVD entry for {cve_id}.",
                    confidence=0.9,
                    title=cve_id,
                    timestamp=ts,
                    source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    raw=cve,
                ))
            result.metadata = {"total": data.get("totalResults", len(result.hits))}
        except Exception as e:
            result.success = False
            result.errors.append(str(e))
        return result
