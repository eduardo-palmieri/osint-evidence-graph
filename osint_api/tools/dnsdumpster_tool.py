"""
DNSDumpster — DNS recon and network map for domains.
Requires OSINT_DNSDUMPSTER_API_KEY. Get key at https://dnsdumpster.com/api/
Returns A, MX, NS, TXT records and host data.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.dnsdumpster.com"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class DNSDumpsterTool(BaseTool):
    info = ToolInfo(
        name="dnsdumpster",
        description=(
            "DNSDumpster — DNS recon: A/MX/NS/TXT records, subdomains, and network map. "
            "Requires OSINT_DNSDUMPSTER_API_KEY from https://dnsdumpster.com/api/"
        ),
        supported_target_types=["domain"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "domain",
        max_results: int = 20, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "dnsdumpster_api_key", None)
        if not api_key:
            return ToolResult(
                source="dnsdumpster", query=target, success=False,
                errors=["OSINT_DNSDUMPSTER_API_KEY not set. Get key at https://dnsdumpster.com/api/"],
            )

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(
                    f"{_BASE}/domain/{target}",
                    headers={"X-API-Key": api_key},
                )
                if resp.status_code == 404:
                    return ToolResult(source="dnsdumpster", query=target, success=True, hits=[],
                                      metadata={"note": "No DNSDumpster data found."})
                if resp.status_code == 429:
                    return ToolResult(source="dnsdumpster", query=target, success=True, hits=[],
                                      metadata={"note": "DNSDumpster rate limit reached."})
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="dnsdumpster", query=target, success=False,
                                  errors=[f"DNSDumpster HTTP {exc.response.status_code}: {exc.response.text[:200]}"])
            except Exception as exc:
                return ToolResult(source="dnsdumpster", query=target, success=False,
                                  errors=[f"DNSDumpster error: {exc}"])

        hits: list[EvidenceHit] = []
        ts = _utc_now()

        def _add_records(record_list: list, rtype: str) -> None:
            for rec in (record_list or [])[:max_results]:
                host = rec.get("host") or rec.get("domain") or ""
                ip   = rec.get("ip") or rec.get("ips") or ""
                asn  = rec.get("asn") or ""
                country = rec.get("country") or ""
                isp  = rec.get("isp") or ""
                val  = rec.get("value") or rec.get("data") or ""

                parts = [f"Type: {rtype}"]
                if host:
                    parts.append(f"Host: {host}")
                if ip:
                    parts.append(f"IP: {ip}")
                if val:
                    parts.append(f"Value: {str(val)[:100]}")
                if isp:
                    parts.append(f"ISP: {isp}")
                if country:
                    parts.append(f"Country: {country}")
                if asn:
                    parts.append(f"ASN: {asn}")

                hits.append(EvidenceHit(
                    entity=host or target,
                    entity_type=f"dns_{rtype.lower()}",
                    title=f"DNS {rtype}: {host or val or target}",
                    summary=". ".join(parts),
                    confidence=0.82,
                    source_url=f"https://dnsdumpster.com",
                    timestamp=ts,
                    raw=rec,
                ))

        _add_records(data.get("a_records") or data.get("dns_records", {}).get("a", []), "A")
        _add_records(data.get("mx_records") or data.get("dns_records", {}).get("mx", []), "MX")
        _add_records(data.get("ns_records") or data.get("dns_records", {}).get("ns", []), "NS")
        _add_records(data.get("txt_records") or data.get("dns_records", {}).get("txt", []), "TXT")
        _add_records(data.get("host_records") or [], "HOST")

        if not hits:
            return ToolResult(source="dnsdumpster", query=target, success=True, hits=[],
                              metadata={"note": "DNSDumpster returned no records.", "raw": data})

        return ToolResult(
            source="dnsdumpster", query=target, success=True, hits=hits[:max_results],
            metadata={"total_records": len(hits)},
        )
