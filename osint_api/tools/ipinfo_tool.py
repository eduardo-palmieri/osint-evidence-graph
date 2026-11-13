"""
IPInfo tool — IP geolocation, ASN, and carrier data.

Endpoint: GET https://ipinfo.io/{ip}?token={token}
Free tier: 50 000 requests/month
Docs: https://ipinfo.io/developers
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://ipinfo.io"
_TIMEOUT = httpx.Timeout(15.0, connect=8.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class IPInfoTool(BaseTool):
    info = ToolInfo(
        name="ipinfo",
        description=(
            "Queries IPInfo for IP geolocation, ASN, carrier, and abuse contact data. "
            "Fast single-request lookup per IP."
        ),
        supported_target_types=["ip", "domain", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        token = self.settings.ipinfo_token
        if not token:
            return ToolResult(
                source="ipinfo", query=target, success=False,
                errors=["OSINT_IPINFO_TOKEN not set. Register at https://ipinfo.io/account/token"],
            )

        # Resolve domain to IP first if needed
        lookup_ip = target
        if not _is_ip(target):
            import socket
            try:
                lookup_ip = socket.gethostbyname(target)
            except Exception as exc:
                return ToolResult(
                    source="ipinfo", query=target, success=False,
                    errors=[f"Could not resolve {target!r} to IP: {exc}"],
                )

        url = f"{_BASE}/{lookup_ip}"
        params = {"token": token}

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(url, params=params)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="ipinfo", query=target, success=False,
                    errors=[f"IPInfo error: {exc.response.status_code} {exc.response.text[:200]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="ipinfo", query=target, success=False,
                    errors=[str(exc)],
                )

        ip = data.get("ip", lookup_ip)
        hostname = data.get("hostname", "")
        city = data.get("city", "")
        region = data.get("region", "")
        country = data.get("country", "")
        org = data.get("org", "")           # "AS15169 Google LLC"
        timezone_str = data.get("timezone", "")
        loc = data.get("loc", "")           # "37.4056,-122.0775"
        postal = data.get("postal", "")
        bogon = data.get("bogon", False)

        summary_parts = [
            f"IPInfo record for {ip}.",
            f"Hostname: {hostname}." if hostname else None,
            f"Location: {city}, {region}, {country}." if city or country else None,
            f"Org/ASN: {org}." if org else None,
            f"Timezone: {timezone_str}." if timezone_str else None,
            f"Coordinates: {loc}." if loc else None,
            "Bogon/reserved address." if bogon else None,
        ]
        summary = " ".join(p for p in summary_parts if p)

        hit = EvidenceHit(
            entity=ip,
            entity_type="ip",
            title=hostname or ip,
            summary=summary,
            confidence=0.90,
            source_url=f"https://ipinfo.io/{ip}",
            timestamp=_utc_now(),
            raw=data,
        )

        return ToolResult(
            source="ipinfo",
            query=target,
            success=True,
            hits=[hit],
            metadata={"resolved_ip": ip, "org": org, "country": country},
        )
