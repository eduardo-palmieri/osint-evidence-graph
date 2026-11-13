"""
IPQualityScore — fraud/proxy/VPN/bot detection for IP addresses.
Free tier available at https://ipqualityscore.com
Set OSINT_IPQUALITYSCORE_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://ipqualityscore.com/api/json/ip"
_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class IPQualityScoreTool(BaseTool):
    info = ToolInfo(
        name="ipqualityscore",
        description=(
            "IPQualityScore — fraud scoring, proxy/VPN/Tor/bot detection for IPs. "
            "Free tier at https://ipqualityscore.com. Set OSINT_IPQUALITYSCORE_API_KEY."
        ),
        supported_target_types=["ip"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "ip",
        max_results: int = 1, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "ipqualityscore_api_key", None)
        if not api_key:
            return ToolResult(
                source="ipqualityscore", query=target, success=False,
                errors=["OSINT_IPQUALITYSCORE_API_KEY not set. Register free at https://ipqualityscore.com"],
            )

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(
                    f"{_BASE}/{api_key}/{target}",
                    params={"strictness": 1, "allow_public_access_points": "true"},
                )
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="ipqualityscore", query=target, success=False,
                                  errors=[f"IPQualityScore HTTP {exc.response.status_code}"])
            except Exception as exc:
                return ToolResult(source="ipqualityscore", query=target, success=False,
                                  errors=[f"IPQualityScore error: {exc}"])

        if not data.get("success", True):
            msg = data.get("message", "Unknown error")
            return ToolResult(source="ipqualityscore", query=target, success=False,
                              errors=[f"IPQualityScore: {msg}"])

        fraud_score   = data.get("fraud_score", 0)
        proxy         = data.get("proxy", False)
        vpn           = data.get("vpn", False)
        tor           = data.get("tor", False)
        bot_status    = data.get("bot_status", False)
        isp           = data.get("ISP", "") or data.get("isp", "")
        country       = data.get("country_code", "")
        city          = data.get("city", "")
        region        = data.get("region", "")
        abuse_vel     = data.get("abuse_velocity", "")
        recent_abuse  = data.get("recent_abuse", False)
        lat           = data.get("latitude")
        lon           = data.get("longitude")

        flags = []
        if tor:        flags.append("Tor")
        if proxy:      flags.append("Proxy")
        if vpn:        flags.append("VPN")
        if bot_status: flags.append("Bot")

        parts = [f"Fraud score: {fraud_score}/100"]
        if flags:
            parts.append(f"Flags: {', '.join(flags)}")
        if recent_abuse:
            parts.append("Recent abuse detected")
        if abuse_vel:
            parts.append(f"Abuse velocity: {abuse_vel}")
        if isp:
            parts.append(f"ISP: {isp}")
        if city and country:
            parts.append(f"Location: {city}, {region}, {country}")
        elif country:
            parts.append(f"Country: {country}")
        if lat and lon:
            parts.append(f"Coordinates: {lat},{lon}")

        confidence = 0.87

        hit = EvidenceHit(
            entity=target,
            entity_type="ip",
            title=f"IPQualityScore: {target} — fraud score {fraud_score}/100",
            summary=". ".join(parts),
            confidence=confidence,
            source_url=f"https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/{target}",
            timestamp=_utc_now(),
            raw=data,
        )

        return ToolResult(
            source="ipqualityscore", query=target, success=True, hits=[hit],
            metadata={"fraud_score": fraud_score, "proxy": proxy, "vpn": vpn, "tor": tor, "bot": bot_status},
        )
