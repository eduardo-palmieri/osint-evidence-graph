"""
GreyNoise — Internet scanner / noise detection for IP addresses.
Community endpoint: free, no key — classifies IPs as noise/riot/unknown.
Full context endpoint: requires OSINT_GREYNOISE_API_KEY (free at greynoise.io).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_COMMUNITY_BASE = "https://api.greynoise.io/v3/community"
_CONTEXT_BASE   = "https://api.greynoise.io/v3/noise/context"
_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class GreyNoiseTool(BaseTool):
    info = ToolInfo(
        name="greynoise",
        description=(
            "GreyNoise — classifies IPs as internet scanners, benign services, or unknown. "
            "Free community tier (no key). Full context requires OSINT_GREYNOISE_API_KEY."
        ),
        supported_target_types=["ip"],
        requires_api_key=False,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "ip",
        max_results: int = 1, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "greynoise_api_key", None)
        headers = {"User-Agent": "OSINT-Research-Tool/1.0", "Accept": "application/json"}
        if api_key:
            headers["key"] = api_key

        async with httpx.AsyncClient(timeout=_TIMEOUT, headers=headers) as client:
            # Try full context endpoint if key available
            if api_key:
                url = f"{_CONTEXT_BASE}/{target}"
            else:
                url = f"{_COMMUNITY_BASE}/{target}"

            try:
                resp = await client.get(url)
                if resp.status_code == 404:
                    return ToolResult(source="greynoise", query=target, success=True, hits=[],
                                      metadata={"note": "IP not observed by GreyNoise."})
                if resp.status_code == 429:
                    return ToolResult(source="greynoise", query=target, success=True, hits=[],
                                      metadata={"note": "GreyNoise rate limit reached."})
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="greynoise", query=target, success=False,
                                  errors=[f"GreyNoise HTTP {exc.response.status_code}"])
            except Exception as exc:
                return ToolResult(source="greynoise", query=target, success=False,
                                  errors=[f"GreyNoise error: {exc}"])

        # Community response: {ip, noise, riot, classification, name, link, last_seen, message}
        noise          = data.get("noise", False)
        riot           = data.get("riot", False)
        classification = data.get("classification", "")
        name           = data.get("name", "")
        last_seen      = data.get("last_seen", "")
        message        = data.get("message", "")

        # Full context extras
        tags           = data.get("tags") or []
        actor          = data.get("actor", "")
        operating_system = data.get("metadata", {}).get("os", "") if isinstance(data.get("metadata"), dict) else ""
        country        = data.get("metadata", {}).get("country", "") if isinstance(data.get("metadata"), dict) else ""
        asn            = data.get("metadata", {}).get("asn", "") if isinstance(data.get("metadata"), dict) else ""

        parts = []
        if classification:
            parts.append(f"Classification: {classification}")
        if noise:
            parts.append("Internet noise/scanner traffic detected")
        if riot:
            parts.append("RIOT: benign service (CDN/cloud/known good)")
        if name:
            parts.append(f"Name: {name}")
        if actor:
            parts.append(f"Actor: {actor}")
        if tags:
            parts.append(f"Tags: {', '.join(tags[:5])}")
        if country:
            parts.append(f"Country: {country}")
        if asn:
            parts.append(f"ASN: {asn}")
        if last_seen:
            parts.append(f"Last seen: {last_seen}")
        if message and not parts:
            parts.append(message)

        summary = ". ".join(parts) if parts else f"GreyNoise record for {target}"

        confidence = 0.88
        if not noise and not riot and not classification:
            confidence = 0.6

        hit = EvidenceHit(
            entity=target,
            entity_type="ip",
            title=f"GreyNoise: {target} — {classification or ('noise' if noise else 'unknown')}",
            summary=summary,
            confidence=confidence,
            source_url=data.get("link") or f"https://viz.greynoise.io/ip/{target}",
            timestamp=last_seen or _utc_now(),
            raw=data,
        )

        return ToolResult(
            source="greynoise", query=target, success=True, hits=[hit],
            metadata={"noise": noise, "riot": riot, "classification": classification},
        )
