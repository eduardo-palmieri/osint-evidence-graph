from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ShodanTool(BaseTool):
    info = ToolInfo(
        name="shodan",
        description="Queries the Shodan Host Search API for IP/domain infrastructure exposure.",
        supported_target_types=["ip", "domain", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    def _is_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    async def _host_lookup(self, client: httpx.AsyncClient, target: str) -> ToolResult:
        api_key = self.settings.shodan_api_key
        if not api_key:
            return ToolResult(
                source=self.info.name,
                query=target,
                success=False,
                errors=["Missing SHODAN_API_KEY in environment."],
            )

        url = f"https://api.shodan.io/shodan/host/{target}"
        params = {"key": api_key}

        try:
            resp = await client.get(url, params=params)
            if resp.status_code == 404:
                return ToolResult(
                    source=self.info.name,
                    query=target,
                    success=True,
                    hits=[],
                    metadata={"note": "No Shodan host record found."},
                )

            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as e:
            return ToolResult(
                source=self.info.name,
                query=target,
                success=False,
                errors=[f"Shodan host lookup failed: {e.response.status_code} {e.response.text[:300]}"],
            )
        except Exception as e:
            return ToolResult(
                source=self.info.name,
                query=target,
                success=False,
                errors=[f"Shodan host lookup error: {str(e)}"],
            )

        hits: list[EvidenceHit] = []

        ip_str = data.get("ip_str") or target
        org = data.get("org")
        isp = data.get("isp")
        os_name = data.get("os")
        ports = data.get("ports") or []
        hostnames = data.get("hostnames") or []
        country = data.get("country_name")
        city = data.get("city")

        summary_parts = [
            f"Shodan host record found for {ip_str}.",
            f"Open ports: {', '.join(map(str, ports))}." if ports else "No ports listed.",
            f"Organization: {org}." if org else None,
            f"ISP: {isp}." if isp else None,
            f"OS: {os_name}." if os_name else None,
            f"Hostnames: {', '.join(hostnames)}." if hostnames else None,
            f"Location: {city}, {country}." if city or country else None,
        ]
        summary = " ".join(p for p in summary_parts if p)

        hits.append(
            EvidenceHit(
                entity=ip_str,
                entity_type="ip",
                title=hostnames[0] if hostnames else ip_str,
                summary=summary,
                confidence=0.85,
                source_url=f"https://www.shodan.io/host/{ip_str}",
                timestamp=_utc_now(),
                raw={
                    "ip_str": ip_str,
                    "org": org,
                    "isp": isp,
                    "os": os_name,
                    "ports": ports,
                    "hostnames": hostnames,
                    "country_name": country,
                    "city": city,
                    "asn": data.get("asn"),
                    "last_update": data.get("last_update"),
                    "vulns": data.get("vulns"),
                    "tags": data.get("tags"),
                },
            )
        )

        return ToolResult(
            source=self.info.name,
            query=target,
            success=True,
            hits=hits,
            metadata={"lookup_type": "host"},
        )

    async def _search_lookup(self, client: httpx.AsyncClient, target: str, max_results: int) -> ToolResult:
        api_key = self.settings.shodan_api_key
        if not api_key:
            return ToolResult(
                source=self.info.name,
                query=target,
                success=False,
                errors=["Missing SHODAN_API_KEY in environment."],
            )

        # If a domain is provided, search by hostname first
        search_query = f'hostname:"{target}"' if "." in target and " " not in target else target

        url = "https://api.shodan.io/shodan/host/search"
        params = {
            "key": api_key,
            "query": search_query,
        }

        try:
            resp = await client.get(url, params=params)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as e:
            return ToolResult(
                source=self.info.name,
                query=target,
                success=False,
                errors=[f"Shodan search failed: {e.response.status_code} {e.response.text[:300]}"],
            )
        except Exception as e:
            return ToolResult(
                source=self.info.name,
                query=target,
                success=False,
                errors=[f"Shodan search error: {str(e)}"],
            )

        matches = data.get("matches") or []
        hits: list[EvidenceHit] = []

        for match in matches[:max_results]:
            ip_str = match.get("ip_str") or ""
            port = match.get("port")
            hostnames = match.get("hostnames") or []
            org = match.get("org")
            isp = match.get("isp")
            product = match.get("product")
            transport = match.get("transport")
            location = match.get("location") or {}
            country = location.get("country_name")
            city = location.get("city")
            domains = match.get("domains") or []

            summary_parts = [
                f"Shodan search match for {ip_str}.",
                f"Port: {port}." if port else None,
                f"Product: {product}." if product else None,
                f"Transport: {transport}." if transport else None,
                f"Organization: {org}." if org else None,
                f"ISP: {isp}." if isp else None,
                f"Hostnames: {', '.join(hostnames)}." if hostnames else None,
                f"Domains: {', '.join(domains)}." if domains else None,
                f"Location: {city}, {country}." if city or country else None,
            ]
            summary = " ".join(p for p in summary_parts if p)

            hits.append(
                EvidenceHit(
                    entity=ip_str or target,
                    entity_type="ip" if ip_str else "query",
                    title=hostnames[0] if hostnames else (domains[0] if domains else ip_str or target),
                    summary=summary,
                    confidence=0.75,
                    source_url=f"https://www.shodan.io/host/{ip_str}" if ip_str else None,
                    timestamp=_utc_now(),
                    raw={
                        "ip_str": ip_str,
                        "port": port,
                        "product": product,
                        "transport": transport,
                        "org": org,
                        "isp": isp,
                        "hostnames": hostnames,
                        "domains": domains,
                        "location": location,
                        "data": match.get("data"),
                        "timestamp": match.get("timestamp"),
                    },
                )
            )

        return ToolResult(
            source=self.info.name,
            query=target,
            success=True,
            hits=hits,
            metadata={
                "lookup_type": "search",
                "total": data.get("total", 0),
                "query_used": search_query,
            },
        )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        timeout = httpx.Timeout(20.0, connect=10.0)

        async with httpx.AsyncClient(timeout=timeout) as client:
            if self._is_ip(target):
                return await self._host_lookup(client, target)

            if target_type == "domain":
                # domain can be searched by hostname, unless user gives a direct IP
                return await self._search_lookup(client, target, max_results=max_results)

            return await self._search_lookup(client, target, max_results=max_results)