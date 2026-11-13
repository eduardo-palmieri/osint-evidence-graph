"""
BGP/ASN intelligence tools — 3 tools, no API key required.

Uses BGPView API (https://bgpview.io) — free, no key needed.
Maps the full IP prefix footprint of an organization from any IP or ASN.

Tools:
  bgp_asn    — ASN details + all announced IPv4/IPv6 prefixes
  bgp_ip     — Which ASN owns an IP, routing/RIR allocation info
  bgp_prefix — Details and announcing ASNs for a CIDR block
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

# BGPView is unreliable — use RIPE NCC stat API + ipapi.is as fallback
_BGPVIEW = "https://api.bgpview.io"          # kept for prefix tool
_RIPE = "https://stat.ripe.net/data"         # RIPE NCC RIPEstat — reliable
_IPAPI = "https://ipapi.is/json"             # IP→ASN lookup fallback
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class BGPASNTool(BaseTool):
    info = ToolInfo(
        name="bgp_asn",
        description=(
            "Retrieves ASN details and all announced IPv4/IPv6 prefixes. "
            "Maps the complete IP footprint of an organization from its ASN number."
        ),
        supported_target_types=["query", "org"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "query",
                  max_results: int = 20, **kwargs: Any) -> ToolResult:
        # Strip "AS" prefix if present
        asn_num = target.upper().lstrip("AS").strip()
        if not asn_num.isdigit():
            return ToolResult(source="bgp_asn", query=target, success=False,
                              errors=[f"Expected an ASN number (e.g. 15169 or AS15169), got: {target!r}"])

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                r_asn = await client.get(
                    f"{_RIPE}/as-overview/data.json",
                    params={"resource": f"AS{asn_num}"},
                )
                r_pfx = await client.get(
                    f"{_RIPE}/announced-prefixes/data.json",
                    params={"resource": f"AS{asn_num}"},
                )
                r_asn.raise_for_status()
                asn_data = r_asn.json().get("data", {})
                pfx_data = r_pfx.json().get("data", {}) if r_pfx.status_code == 200 else {}
            except Exception as exc:
                return ToolResult(source="bgp_asn", query=target, success=False, errors=[str(exc)])

        name = asn_data.get("holder", "") or asn_data.get("name", "")
        prefixes = pfx_data.get("prefixes", [])[:max_results]
        prefix_strs = [p.get("prefix", "") for p in prefixes]

        summary = (
            f"AS{asn_num} — {name}. "
            f"Announced prefixes ({len(prefixes)}): {', '.join(prefix_strs[:8])}."
        )

        return ToolResult(
            source="bgp_asn", query=target, success=True,
            hits=[EvidenceHit(
                entity=f"AS{asn_num}", entity_type="asn",
                title=f"AS{asn_num} — {name}",
                summary=summary, confidence=0.92,
                source_url=f"https://stat.ripe.net/AS{asn_num}",
                timestamp=_utc_now(),
                raw={"asn": asn_data, "prefixes": pfx_data},
            )],
            metadata={"asn": asn_num, "name": name,
                      "prefix_count": len(prefixes),
                      "prefixes": prefix_strs},
        )


class BGPIPTool(BaseTool):
    info = ToolInfo(
        name="bgp_ip",
        description="Identifies the ASN, organization, and RIR allocation for any IP address.",
        supported_target_types=["ip", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "ip",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            # Primary: RIPE NCC RIPEstat network-info
            try:
                ripe_resp = await client.get(
                    f"{_RIPE}/network-info/data.json",
                    params={"resource": target},
                )
                ripe_resp.raise_for_status()
                ripe_data = ripe_resp.json().get("data", {})

                # Also get prefix overview
                prefix = ripe_data.get("prefix", target)
                asns = ripe_data.get("asns", [])
                asn_num = asns[0] if asns else ""

                # Get ASN holder name via RIPE
                asn_name = ""
                if asn_num:
                    try:
                        asn_resp = await client.get(
                            f"{_RIPE}/as-overview/data.json",
                            params={"resource": f"AS{asn_num}"},
                        )
                        asn_name = asn_resp.json().get("data", {}).get("holder", "")
                    except Exception:
                        pass

                summary = (
                    f"IP {target} belongs to prefix {prefix}. "
                    + (f"Announced by AS{asn_num} ({asn_name})." if asn_num else "")
                )

                return ToolResult(
                    source="bgp_ip", query=target, success=True,
                    hits=[EvidenceHit(
                        entity=target, entity_type="ip_prefix",
                        title=f"{target} -> AS{asn_num} ({asn_name})" if asn_num else target,
                        summary=summary, confidence=0.92,
                        source_url=f"https://stat.ripe.net/widget/prefix-overview#w.resource={prefix}",
                        timestamp=_utc_now(),
                        raw=ripe_data,
                    )],
                    metadata={"prefix": prefix, "asns": asns},
                )
            except Exception:
                pass

            # Fallback: ipapi.is
            try:
                ip_resp = await client.get(_IPAPI, params={"q": target})
                ip_resp.raise_for_status()
                d = ip_resp.json()
                asn_info = d.get("asn", {})
                asn_num = asn_info.get("asn", "")
                asn_name = asn_info.get("org", "") or asn_info.get("name", "")
                country = d.get("country_code", "") or d.get("country", "")
                summary = (
                    f"IP {target}. ASN: AS{asn_num} ({asn_name}). Country: {country}."
                )
                return ToolResult(
                    source="bgp_ip", query=target, success=True,
                    hits=[EvidenceHit(
                        entity=target, entity_type="ip_prefix",
                        title=f"{target} -> AS{asn_num} ({asn_name})",
                        summary=summary, confidence=0.88,
                        source_url=None, timestamp=_utc_now(), raw=d,
                    )],
                    metadata={"source": "ipapi.is"},
                )
            except Exception as exc:
                return ToolResult(source="bgp_ip", query=target, success=False,
                                  errors=[f"BGP lookup failed (RIPE + ipapi.is): {exc}"])


class BGPPrefixTool(BaseTool):
    info = ToolInfo(
        name="bgp_prefix",
        description="Retrieves BGP routing details and announcing ASNs for a CIDR prefix.",
        supported_target_types=["query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "query",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        # URL-encode the slash in CIDR notation
        encoded = target.replace("/", "%2F")
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/prefix/{encoded}")
                resp.raise_for_status()
                data = resp.json().get("data", {})
            except Exception as exc:
                return ToolResult(source="bgp_prefix", query=target, success=False, errors=[str(exc)])

        name = data.get("name", "")
        description = data.get("description", "")
        country = data.get("country_code", "")
        asns = data.get("asns", [])
        rir = data.get("rir_allocation", {})

        asn_str = ", ".join(f"AS{a.get('asn','?')} ({a.get('name','')})" for a in asns[:5])
        summary = (
            f"Prefix {target} — {name}. {description}. Country: {country}. "
            f"Announced by: {asn_str}."
            + (f" RIR: {rir.get('rir_name','')}." if rir else "")
        )

        return ToolResult(
            source="bgp_prefix", query=target, success=True,
            hits=[EvidenceHit(
                entity=target, entity_type="bgp_prefix",
                title=f"Prefix: {target} ({name})",
                summary=summary, confidence=0.90,
                source_url=f"https://bgpview.io/prefix/{target}",
                timestamp=_utc_now(), raw=data,
            )],
            metadata={"name": name, "country": country, "asn_count": len(asns)},
        )
