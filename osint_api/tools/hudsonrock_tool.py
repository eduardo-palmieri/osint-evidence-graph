"""
Hudson Rock Cavalier — free infostealer / credential-exposure lookup.
No API key required.  Checks whether an email or domain appears in
infostealer logs (Lumma, RedLine, Vidar, etc.).

Endpoints used:
  GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-login?username=<email>
  GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=<domain>
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)
_HEADERS = {"User-Agent": "OSINT-Research-Tool/1.0"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class HudsonRockTool(BaseTool):
    info = ToolInfo(
        name="hudsonrock",
        description=(
            "Hudson Rock Cavalier — checks whether an email or domain appears in "
            "infostealer credential logs (Lumma, RedLine, Vidar, etc.). Free, no API key."
        ),
        supported_target_types=["email", "domain"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "email",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        async with httpx.AsyncClient(timeout=_TIMEOUT, headers=_HEADERS) as client:
            try:
                if target_type == "email":
                    resp = await client.get(
                        f"{_BASE}/search-by-login",
                        params={"username": target, "email": target},
                    )
                elif target_type == "domain":
                    resp = await client.get(
                        f"{_BASE}/search-by-domain",
                        params={"domain": target},
                    )
                else:
                    return ToolResult(
                        source="hudsonrock", query=target, success=True, hits=[],
                        metadata={"note": f"Hudson Rock does not support target type '{target_type}'."},
                    )

                if resp.status_code == 404:
                    return ToolResult(
                        source="hudsonrock", query=target, success=True, hits=[],
                        metadata={"note": "No infostealer records found in Hudson Rock."},
                    )
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="hudsonrock", query=target, success=False,
                    errors=[f"Hudson Rock HTTP {exc.response.status_code}: {exc.response.text[:200]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="hudsonrock", query=target, success=False,
                    errors=[f"Hudson Rock error: {exc}"],
                )

        # API returns {"stealers": [...]} or {"message": "..."}
        message = data.get("message", "")
        if isinstance(message, str) and message.lower() in ("not found", "no results"):
            return ToolResult(
                source="hudsonrock", query=target, success=True, hits=[],
                metadata={"note": "No infostealer records found in Hudson Rock."},
            )

        stealers = data.get("stealers") or []
        if not stealers:
            # Some endpoints return a flat object when there's one hit
            if data.get("computer_name") or data.get("operating_system"):
                stealers = [data]
            else:
                return ToolResult(
                    source="hudsonrock", query=target, success=True, hits=[],
                    metadata={"note": "No infostealer records found in Hudson Rock."},
                )

        hits: list[EvidenceHit] = []
        for rec in stealers[:max_results]:
            stealer   = rec.get("stealer_family") or rec.get("malware_family") or "Unknown stealer"
            comp_name = rec.get("computer_name", "")
            os_info   = rec.get("operating_system", "")
            date_str  = rec.get("date_uploaded") or rec.get("date") or _utc_now()
            antiviruses = rec.get("antiviruses") or []
            creds_count = rec.get("credentials", 0)

            parts = [f"Stealer: {stealer}"]
            if comp_name:
                parts.append(f"Machine: {comp_name}")
            if os_info:
                parts.append(f"OS: {os_info}")
            if creds_count:
                parts.append(f"Credentials in log: {creds_count}")
            if antiviruses:
                parts.append(f"AV present: {', '.join(antiviruses[:3])}")

            hits.append(EvidenceHit(
                entity=target,
                entity_type="infostealer_log",
                title=f"Infostealer exposure: {stealer}",
                summary=". ".join(parts) + f". Found in Hudson Rock infostealer database.",
                confidence=0.88,
                source_url="https://www.hudsonrock.com",
                timestamp=date_str,
                raw=rec,
            ))

        return ToolResult(
            source="hudsonrock",
            query=target,
            success=True,
            hits=hits,
            metadata={"total_records": len(stealers)},
        )
