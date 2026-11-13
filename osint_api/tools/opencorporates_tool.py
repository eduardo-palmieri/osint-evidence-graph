"""
OpenCorporates tool — searches the world's largest open company database.
Covers 200+ jurisdictions. Returns incorporation details, officers, registered agents.
Free tier: 10 req/min, no key required for basic search.
"""
from __future__ import annotations

import httpx
from datetime import datetime, timezone

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.opencorporates.com/v0.4"
_HEADERS = {"User-Agent": "OSINT-LLM/1.0 (https://github.com/local-osint; osint-research@local) python-httpx"}


class OpenCorporatesTool(BaseTool):
    info = ToolInfo(
        name="opencorporates",
        description=(
            "Searches OpenCorporates for company registration records across 200+ jurisdictions. "
            "Returns incorporation date, status, registered address, officers, and jurisdiction. "
            "Useful for shell company investigations and beneficial ownership research."
        ),
        supported_target_types=["query", "org", "person"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 10,
        **kwargs,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = datetime.now(timezone.utc).isoformat()

        try:
            async with httpx.AsyncClient(timeout=15, headers=_HEADERS) as client:
                # Search companies
                resp = await client.get(f"{_BASE}/companies/search", params={
                    "q":        target,
                    "per_page": max_results,
                    "format":   "json",
                })
                resp.raise_for_status()
                data = resp.json()

            companies = data.get("results", {}).get("companies", [])
            if not companies:
                result.metadata = {"note": "No companies found on OpenCorporates"}
                return result

            for item in companies[:max_results]:
                co = item.get("company", {})
                name         = co.get("name", target)
                number       = co.get("company_number", "")
                jurisdiction = co.get("jurisdiction_code", "")
                status       = co.get("current_status", "unknown")
                inc_date     = co.get("incorporation_date", "")
                address      = co.get("registered_address_in_full", "") or ""
                company_type = co.get("company_type", "")
                oc_url       = co.get("opencorporates_url", "")
                inactive     = co.get("inactive", False)

                parts = [f"Status: {'INACTIVE' if inactive else status}"]
                if jurisdiction:  parts.append(f"Jurisdiction: {jurisdiction.upper()}")
                if company_type:  parts.append(f"Type: {company_type}")
                if inc_date:      parts.append(f"Incorporated: {inc_date}")
                if number:        parts.append(f"Number: {number}")
                if address:       parts.append(f"Address: {address[:120]}")

                summary = f"{name} — " + " | ".join(parts)

                result.hits.append(EvidenceHit(
                    entity=name,
                    entity_type="org",
                    title=name,
                    summary=summary[:600],
                    confidence=0.75,
                    source_url=oc_url,
                    timestamp=ts,
                    raw=co,
                ))

            # If target looks like a person, also search officers
            if target_type == "person":
                await self._search_officers(target, max_results, ts, result, client if False else None)

            result.metadata = {"companies_found": len(result.hits)}

        except Exception as exc:
            result.success = False
            result.errors.append(str(exc))

        return result

    async def _search_officers(
        self, target: str, max_results: int, ts: str,
        result: ToolResult, _client
    ) -> None:
        try:
            async with httpx.AsyncClient(timeout=15, headers=_HEADERS) as client:
                resp = await client.get(f"{_BASE}/officers/search", params={
                    "q":        target,
                    "per_page": max_results,
                    "format":   "json",
                })
                if resp.status_code != 200:
                    return
                data = resp.json()

            officers = data.get("results", {}).get("officers", [])
            for item in officers[:max_results]:
                off = item.get("officer", {})
                name     = off.get("name", target)
                position = off.get("position", "")
                co_name  = off.get("company", {}).get("name", "")
                co_juris = off.get("company", {}).get("jurisdiction_code", "")
                start    = off.get("start_date", "")
                end      = off.get("end_date", "")

                active = "Current" if not end else f"Until {end}"
                summary = (
                    f"{name} — {position} at {co_name} ({co_juris.upper() if co_juris else 'unknown'})"
                    f" | {active}"
                )
                if start:
                    summary += f" | Since: {start}"

                result.hits.append(EvidenceHit(
                    entity=name,
                    entity_type="person",
                    title=f"Officer: {name} @ {co_name}",
                    summary=summary[:500],
                    confidence=0.75,
                    source_url=off.get("opencorporates_url", ""),
                    timestamp=ts,
                    raw=off,
                ))
        except Exception:
            pass
