"""
GeoIP Batch tool — geolocate up to 100 IPs in a single request.

Uses IPInfo's batch API (same key as the existing ipinfo tool).
POST https://ipinfo.io/batch?token={token}

Useful for enriching lists of IPs from logs, threat feeds, or scan results.
Input: comma-separated IPs or newline-separated.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class GeoIPBatchTool(BaseTool):
    info = ToolInfo(
        name="geoip_batch",
        description=(
            "Geolocates up to 100 IP addresses in a single request using IPInfo. "
            "Input: comma or newline separated IPs. Uses existing OSINT_IPINFO_TOKEN."
        ),
        supported_target_types=["query"],
        requires_api_key=False,  # works without token but rate-limited
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(self, target: str, target_type: str = "query",
                  max_results: int = 100, **kwargs: Any) -> ToolResult:
        # Extract IPs from target string
        ips = list(dict.fromkeys(_IP_RE.findall(target)))[:min(max_results, 100)]

        if not ips:
            return ToolResult(source="geoip_batch", query=target, success=False,
                              errors=["No valid IP addresses found in input."])

        token = self.settings.ipinfo_token
        url = "https://ipinfo.io/batch"
        params = {"token": token} if token else {}

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.post(url, json=ips, params=params)
                resp.raise_for_status()
                data = resp.json()
            except Exception as exc:
                return ToolResult(source="geoip_batch", query=target,
                                  success=False, errors=[str(exc)])

        hits: list[EvidenceHit] = []
        for ip, info in data.items():
            if "error" in info:
                continue
            org = info.get("org", "")
            city = info.get("city", "")
            country = info.get("country", "")
            hostname = info.get("hostname", "")
            is_bogon = info.get("bogon", False)

            summary = (
                f"{ip}: {city}, {country}."
                + (f" Org: {org}." if org else "")
                + (f" Hostname: {hostname}." if hostname else "")
                + (" Bogon." if is_bogon else "")
            )

            hits.append(EvidenceHit(
                entity=ip, entity_type="ip",
                title=f"{ip} — {city}, {country}",
                summary=summary, confidence=0.88,
                source_url=f"https://ipinfo.io/{ip}",
                timestamp=_utc_now(),
                raw=info,
            ))

        return ToolResult(
            source="geoip_batch", query=target, success=True,
            hits=hits, metadata={"ips_requested": len(ips), "ips_resolved": len(hits)},
        )
