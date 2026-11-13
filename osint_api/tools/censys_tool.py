"""
Censys ASM API tool — Attack Surface Management platform.

Uses the Censys ASM API (app.censys.io) with Organization ID authentication.

Endpoints used:
  GET  /api/v1/assets/hosts            — list hosts in your ASM inventory
  GET  /api/v1/assets/domains          — list domains in your ASM inventory
  GET  /api/v1/assets/certificates     — list certificates
  POST /api/v1/seeds                   — query seeds (root domains/IPs)

Auth: Bearer token using OSINT_CENSYS_ORG_ID as the API key.
Docs: https://app.censys.io/api
Credentials: OSINT_CENSYS_ORG_ID in .env
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://app.censys.io/api/v1"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _headers(settings) -> dict[str, str] | None:
    """Return ASM auth headers using Organization ID."""
    org_id = getattr(settings, "censys_org_id", None) or settings.censys_api_id
    if org_id:
        return {
            "Authorization": f"Bearer {org_id}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Censys-Organization-Id": org_id,
        }
    return None


def _missing_key_result(query: str) -> ToolResult:
    return ToolResult(
        source="censys",
        query=query,
        success=False,
        errors=[
            "Censys ASM credentials not configured. "
            "Set OSINT_CENSYS_ORG_ID in .env. "
            "Find it at app.censys.io under your organization settings."
        ],
    )


def _service_summary(services: list[dict[str, Any]]) -> str:
    """Produce a compact string of open ports/services."""
    parts: list[str] = []
    for svc in services:
        port = svc.get("port", "?")
        proto = svc.get("transport_protocol", "")
        name = svc.get("extended_service_name") or svc.get("service_name", "")
        parts.append(f"{port}/{proto}/{name}" if name else f"{port}/{proto}")
    return ", ".join(parts) if parts else "none"


def _build_host_hit(data: dict[str, Any], query: str) -> EvidenceHit:
    """Parse a Censys host record into an EvidenceHit."""
    ip = data.get("ip", query)
    services = data.get("services", [])
    location = data.get("location", {})
    asn_info = data.get("autonomous_system", {})
    labels = data.get("labels", [])
    last_updated = data.get("last_updated_at", _utc_now())

    country = location.get("country", "")
    city = location.get("city", "")
    asn = asn_info.get("asn", "")
    org = asn_info.get("description") or asn_info.get("name", "")
    bgp_prefix = asn_info.get("bgp_prefix", "")

    svc_str = _service_summary(services[:10])

    summary_parts = [
        f"Censys host record for {ip}.",
        f"Open services: {svc_str}." if svc_str != "none" else "No services listed.",
        f"Location: {city}, {country}." if city or country else None,
        f"ASN: AS{asn} ({org})." if asn else (f"Org: {org}." if org else None),
        f"BGP prefix: {bgp_prefix}." if bgp_prefix else None,
        f"Labels: {', '.join(labels)}." if labels else None,
        f"Last updated: {last_updated[:10]}." if last_updated else None,
    ]
    summary = " ".join(p for p in summary_parts if p)

    return EvidenceHit(
        entity=ip,
        entity_type="ip",
        title=ip,
        summary=summary,
        confidence=0.85,
        source_url=f"https://search.censys.io/hosts/{ip}",
        timestamp=last_updated,
        raw={
            "ip": ip,
            "services": services[:20],
            "location": location,
            "autonomous_system": asn_info,
            "labels": labels,
        },
    )


class CensysTool(BaseTool):
    info = ToolInfo(
        name="censys",
        description=(
            "Queries the Censys ASM API for attack surface intelligence. "
            "Returns hosts, domains, certificates, and open services from your "
            "Censys ASM inventory. Requires Organization ID from app.censys.io."
        ),
        supported_target_types=["ip", "domain", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def _fetch_assets(
        self,
        client: httpx.AsyncClient,
        asset_type: str,
        target: str,
        max_results: int,
        headers: dict,
    ) -> list[dict]:
        """Fetch assets of a given type from Censys ASM."""
        try:
            resp = await client.get(
                f"{_BASE}/assets/{asset_type}",
                headers=headers,
                params={"pageSize": min(max_results, 50), "q": target},
            )
            if resp.status_code == 404:
                return []
            resp.raise_for_status()
            data = resp.json()
            return data.get("assets", data.get("results", data.get("hits", [])))
        except Exception:
            return []

    def _make_hit(self, asset: dict, asset_type: str, target: str) -> EvidenceHit:
        name = (
            asset.get("name") or asset.get("ipAddress") or
            asset.get("domain") or asset.get("ip") or target
        )
        services = asset.get("services", asset.get("openPorts", []))
        tags = asset.get("tags", [])
        last_seen = (asset.get("lastUpdatedAt") or asset.get("discoveredAt") or "")[:10]
        country = asset.get("countryCode") or ""
        org = asset.get("autonomousSystem", {}).get("name", "") if isinstance(asset.get("autonomousSystem"), dict) else ""

        svc_str = ""
        if isinstance(services, list) and services:
            if isinstance(services[0], dict):
                svc_str = ", ".join(str(s.get("port", s)) for s in services[:5])
            else:
                svc_str = ", ".join(str(s) for s in services[:5])

        summary_parts = [f"Censys ASM [{asset_type}]: {name}"]
        if svc_str:
            summary_parts.append(f"Services: {svc_str}")
        if country:
            summary_parts.append(f"Country: {country}")
        if org:
            summary_parts.append(f"Org: {org}")
        if tags:
            summary_parts.append(f"Tags: {', '.join(str(t) for t in tags[:3])}")
        if last_seen:
            summary_parts.append(f"Last seen: {last_seen}")

        return EvidenceHit(
            entity=str(name),
            entity_type=asset_type,
            title=f"{asset_type}: {name}",
            summary=" | ".join(summary_parts),
            confidence=0.85,
            source_url=f"https://app.censys.io/hosts/{name}" if asset_type == "hosts" else None,
            timestamp=last_seen or _utc_now(),
            raw=asset,
        )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        headers = _headers(self.settings)
        if not headers:
            return _missing_key_result(target)

        # Choose asset types based on target
        if _is_ip(target) or target_type == "ip":
            asset_types = ["hosts"]
        elif target_type == "domain":
            asset_types = ["domains", "hosts", "certificates"]
        else:
            asset_types = ["hosts", "domains"]

        all_hits: list[EvidenceHit] = []

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            for asset_type in asset_types:
                if len(all_hits) >= max_results:
                    break
                try:
                    assets = await self._fetch_assets(
                        client, asset_type, target, max_results, headers
                    )
                    for asset in assets[:max_results]:
                        all_hits.append(self._make_hit(asset, asset_type, target))
                except httpx.HTTPStatusError as exc:
                    return ToolResult(
                        source="censys", query=target, success=False,
                        errors=[f"Censys ASM error: {exc.response.status_code} {exc.response.text[:200]}"],
                    )
                except Exception as exc:
                    return ToolResult(
                        source="censys", query=target, success=False,
                        errors=[f"Censys ASM error: {exc}"],
                    )

        if not all_hits:
            return ToolResult(
                source="censys", query=target, success=True, hits=[],
                metadata={"note": "No assets found in Censys ASM inventory for this target."},
            )

        return ToolResult(
            source="censys",
            query=target,
            success=True,
            hits=all_hits[:max_results],
            metadata={"asset_types_queried": asset_types},
        )
