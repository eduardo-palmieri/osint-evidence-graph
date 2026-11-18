"""
Censys Search API v2 tool — internet-wide host/certificate scan database.

Uses the Censys Search API (search.censys.io/api/v2) with Basic auth.

Endpoints used:
  GET  /api/v2/hosts/{ip}        — full host record for a known IP
  POST /api/v2/hosts/search      — query the full Censys host index

Auth: HTTP Basic  OSINT_CENSYS_API_ID : OSINT_CENSYS_API_SECRET
Docs: https://search.censys.io/api
Credentials: get them at search.censys.io → Account → API
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://search.censys.io/api/v2"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _auth(settings) -> tuple[str, str] | None:
    api_id     = getattr(settings, "censys_api_id",     None)
    api_secret = getattr(settings, "censys_api_secret", None)
    if api_id and api_secret:
        return (api_id, api_secret)
    return None


def _missing_key_result(query: str) -> ToolResult:
    return ToolResult(
        source="censys",
        query=query,
        success=False,
        errors=[
            "Censys Search API credentials not configured. "
            "Set OSINT_CENSYS_API_ID and OSINT_CENSYS_API_SECRET in .env. "
            "Get them at search.censys.io → Account → API."
        ],
    )


def _remaining(response: httpx.Response) -> int | None:
    val = response.headers.get("X-Censys-Remaining-Queries")
    try:
        return int(val) if val is not None else None
    except (TypeError, ValueError):
        return None


def _service_summary(services: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for svc in services[:10]:
        port  = svc.get("port", "?")
        proto = svc.get("transport_protocol", "")
        name  = svc.get("extended_service_name") or svc.get("service_name", "")
        parts.append(f"{port}/{proto}/{name}" if name else f"{port}/{proto}")
    return ", ".join(parts) if parts else "none"


def _build_host_hit(data: dict[str, Any], query: str) -> EvidenceHit:
    """Parse a Censys v2 host record into an EvidenceHit."""
    ip       = data.get("ip", query)
    services = data.get("services", [])
    loc      = data.get("location", {})
    asn_info = data.get("autonomous_system", {})
    labels   = data.get("labels", [])
    updated  = data.get("last_updated_at", _utc_now())

    country    = loc.get("country", "")
    city       = loc.get("city", "")
    asn        = asn_info.get("asn", "")
    org        = asn_info.get("description") or asn_info.get("name", "")
    bgp_prefix = asn_info.get("bgp_prefix", "")
    svc_str    = _service_summary(services)

    parts = [
        f"Censys host record for {ip}.",
        f"Open services: {svc_str}." if svc_str != "none" else "No services listed.",
        f"Location: {city}, {country}." if city or country else None,
        f"ASN: AS{asn} ({org})." if asn else (f"Org: {org}." if org else None),
        f"BGP prefix: {bgp_prefix}." if bgp_prefix else None,
        f"Labels: {', '.join(labels)}." if labels else None,
        f"Last updated: {updated[:10]}." if updated else None,
    ]
    summary = " ".join(p for p in parts if p)

    return EvidenceHit(
        entity=ip,
        entity_type="ip",
        title=ip,
        summary=summary,
        confidence=0.85,
        source_url=f"https://search.censys.io/hosts/{ip}",
        timestamp=updated,
        raw={
            "ip": ip,
            "services": services[:20],
            "location": loc,
            "autonomous_system": asn_info,
            "labels": labels,
        },
    )


class CensysTool(BaseTool):
    info = ToolInfo(
        name="censys",
        description=(
            "Queries the Censys Search API v2 for internet-wide host intelligence. "
            "Direct IP lookup returns services, location, ASN, and labels. "
            "Domain and query targets use the full-text host search index. "
            "Requires API ID + Secret from search.censys.io."
        ),
        supported_target_types=["ip", "domain", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    # ── IP host lookup ────────────────────────────────────────────────────────

    async def _lookup_host(
        self,
        client: httpx.AsyncClient,
        ip: str,
        auth: tuple[str, str],
    ) -> tuple[list[EvidenceHit], int | None, str | None]:
        """GET /api/v2/hosts/{ip} — returns (hits, remaining, note)."""
        resp = await client.get(f"{_BASE}/hosts/{ip}", auth=auth)
        remaining = _remaining(resp)

        if resp.status_code == 404:
            return [], remaining, f"No Censys host record found for {ip}."

        resp.raise_for_status()
        body   = resp.json()
        result = body.get("result", body)
        hit    = _build_host_hit(result, ip)
        return [hit], remaining, None

    # ── Full-text host search ─────────────────────────────────────────────────

    async def _search_hosts(
        self,
        client: httpx.AsyncClient,
        query: str,
        max_results: int,
        auth: tuple[str, str],
    ) -> tuple[list[EvidenceHit], int | None]:
        """POST /api/v2/hosts/search — returns (hits, remaining)."""
        payload = {"q": query, "per_page": min(max_results, 100)}
        resp    = await client.post(f"{_BASE}/hosts/search", json=payload, auth=auth)
        remaining = _remaining(resp)
        resp.raise_for_status()

        body  = resp.json()
        hits_raw = body.get("result", {}).get("hits", [])
        hits = [_build_host_hit(h, query) for h in hits_raw[:max_results]]
        return hits, remaining

    # ── Public entry point ────────────────────────────────────────────────────

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        auth = _auth(self.settings)
        if not auth:
            return _missing_key_result(target)

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                # ── Direct IP lookup ──────────────────────────────────────────
                if _is_ip(target) or target_type == "ip":
                    hits, remaining, note = await self._lookup_host(client, target, auth)
                    meta: dict[str, Any] = {"lookup_type": "host"}
                    if remaining is not None:
                        meta["remaining_queries"] = remaining
                    if note:
                        meta["note"] = note
                    return ToolResult(
                        source="censys", query=target,
                        success=True, hits=hits, metadata=meta,
                    )

                # ── Domain → search by parsed hostname ────────────────────────
                if target_type == "domain":
                    q = f'parsed.names: {target}'
                else:
                    q = target   # pass raw Censys query through unchanged

                hits, remaining = await self._search_hosts(client, q, max_results, auth)
                meta = {"lookup_type": "search", "query_used": q}
                if remaining is not None:
                    meta["remaining_queries"] = remaining
                if not hits:
                    meta["note"] = f"No Censys hosts matched query: {q}"
                return ToolResult(
                    source="censys", query=target,
                    success=True, hits=hits, metadata=meta,
                )

            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="censys", query=target, success=False,
                    errors=[f"Censys API error: {exc.response.status_code} {exc.response.text[:200]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="censys", query=target, success=False,
                    errors=[f"Censys error: {exc}"],
                )
