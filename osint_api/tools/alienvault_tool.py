"""
AlienVault OTX — Open Threat Exchange IOC lookup.
Free API key at https://otx.alienvault.com
Set OSINT_ALIENVAULT_API_KEY in .env after registering.
Supports IP, domain, email, and username indicator lookups.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://otx.alienvault.com/api/v1/indicators"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AlienVaultTool(BaseTool):
    info = ToolInfo(
        name="alienvault",
        description=(
            "AlienVault OTX — threat intelligence IOC lookup: pulses, malware, "
            "passive DNS, and reputation data. Free key at https://otx.alienvault.com"
        ),
        supported_target_types=["ip", "domain", "email", "username"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "ip",
        max_results: int = 10, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "alienvault_api_key", None)
        if not api_key:
            return ToolResult(
                source="alienvault", query=target, success=False,
                errors=["OSINT_ALIENVAULT_API_KEY not set. Register free at https://otx.alienvault.com"],
            )

        headers = {"X-OTX-API-KEY": api_key, "User-Agent": "OSINT-Research-Tool/1.0"}

        # Map target type to OTX indicator type
        if target_type == "ip":
            itype = "IPv4"
        elif target_type == "domain":
            itype = "domain"
        else:
            # email/username — search via hostname as best proxy
            itype = "hostname"

        sections = ["general", "malware", "passive_dns"] if target_type in ("ip", "domain") else ["general"]

        async with httpx.AsyncClient(timeout=_TIMEOUT, headers=headers) as client:
            async def _fetch(section: str) -> dict:
                try:
                    resp = await client.get(f"{_BASE}/{itype}/{target}/{section}")
                    if resp.status_code in (404, 400):
                        return {}
                    resp.raise_for_status()
                    return resp.json()
                except Exception:
                    return {}

            results = await asyncio.gather(*[_fetch(s) for s in sections])

        general    = results[0] if len(results) > 0 else {}
        malware    = results[1] if len(results) > 1 else {}
        passive_dns = results[2] if len(results) > 2 else {}

        if not general:
            return ToolResult(source="alienvault", query=target, success=True, hits=[],
                              metadata={"note": "No AlienVault OTX data found."})

        hits: list[EvidenceHit] = []
        ts = _utc_now()

        # General / reputation
        pulse_count    = general.get("pulse_info", {}).get("count", 0)
        reputation     = general.get("reputation", 0)
        country        = general.get("country_name", "") or general.get("country", "")
        asn            = general.get("asn", "")
        threat_score   = general.get("threat_score", 0)
        malware_families = []
        for p in (general.get("pulse_info", {}).get("pulses") or [])[:5]:
            malware_families += p.get("malware_families") or []

        parts = []
        if pulse_count:
            parts.append(f"OTX pulse count: {pulse_count}")
        if reputation:
            parts.append(f"Reputation score: {reputation}")
        if threat_score:
            parts.append(f"Threat score: {threat_score}")
        if country:
            parts.append(f"Country: {country}")
        if asn:
            parts.append(f"ASN: {asn}")
        if malware_families:
            unique_families = list(dict.fromkeys(malware_families))[:5]
            parts.append(f"Malware families: {', '.join(unique_families)}")

        if parts:
            hits.append(EvidenceHit(
                entity=target,
                entity_type="threat_intel",
                title=f"AlienVault OTX: {target} ({pulse_count} pulses)",
                summary=". ".join(parts),
                confidence=0.83,
                source_url=f"https://otx.alienvault.com/indicator/{itype.lower()}/{target}",
                timestamp=ts,
                raw=general,
            ))

        # Malware samples
        for sample in (malware.get("data") or [])[:max_results]:
            hash_val = sample.get("hash", "")
            date_    = sample.get("date", ts)
            if hash_val:
                hits.append(EvidenceHit(
                    entity=hash_val,
                    entity_type="malware_sample",
                    title=f"Malware sample: {hash_val[:16]}...",
                    summary=f"Malware hash associated with {target}: {hash_val}",
                    confidence=0.85,
                    source_url=f"https://otx.alienvault.com/indicator/file/{hash_val}",
                    timestamp=date_,
                    raw=sample,
                ))

        # Passive DNS
        for record in (passive_dns.get("passive_dns") or [])[:5]:
            hostname = record.get("hostname", "")
            address  = record.get("address", "")
            first    = record.get("first", ts)
            last     = record.get("last", ts)
            if hostname or address:
                hits.append(EvidenceHit(
                    entity=hostname or address,
                    entity_type="passive_dns",
                    title=f"Passive DNS: {hostname} → {address}",
                    summary=f"DNS resolution: {hostname} → {address}. First seen: {first}. Last seen: {last}",
                    confidence=0.80,
                    source_url=f"https://otx.alienvault.com/indicator/{itype.lower()}/{target}",
                    timestamp=last,
                    raw=record,
                ))

        if not hits:
            return ToolResult(source="alienvault", query=target, success=True, hits=[],
                              metadata={"note": "AlienVault OTX: no threat data found."})

        return ToolResult(
            source="alienvault", query=target, success=True, hits=hits[:max_results],
            metadata={"pulse_count": pulse_count, "reputation": reputation},
        )
