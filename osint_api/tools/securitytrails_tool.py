"""
SecurityTrails tools — 3 tools, requires OSINT_SECURITYTRAILS_API_KEY.

Free plan: 50 queries/month. Register at https://securitytrails.com/
Provides historical DNS and comprehensive subdomain data — often more
complete than crt.sh because it includes passive DNS, not just certificates.

Tools:
  securitytrails_subdomains  — Full subdomain list for a domain
  securitytrails_dns_history — Historical DNS records with first/last seen dates
  securitytrails_whois       — Enhanced WHOIS with full contact details
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.securitytrails.com/v1"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(api_key: str) -> dict[str, str]:
    return {"APIKEY": api_key, "Accept": "application/json"}


def _missing_key(source: str, target: str) -> ToolResult:
    return ToolResult(
        source=source, query=target, success=False,
        errors=["OSINT_SECURITYTRAILS_API_KEY not set. "
                "Register free at https://securitytrails.com/"],
    )


class SecurityTrailsSubdomainsTool(BaseTool):
    info = ToolInfo(
        name="securitytrails_subdomains",
        description=(
            "Enumerates all known subdomains using SecurityTrails passive DNS data. "
            "Often more complete than certificate transparency alone."
        ),
        supported_target_types=["domain", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 50, **kwargs: Any) -> ToolResult:
        key = self.settings.securitytrails_api_key
        if not key:
            return _missing_key("securitytrails_subdomains", target)

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(
                    f"{_BASE}/domain/{target}/subdomains",
                    headers=_headers(key),
                    params={"children_only": "false", "include_inactive": "true"},
                )
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="securitytrails_subdomains", query=target,
                                  success=False,
                                  errors=[f"SecurityTrails error: {exc.response.status_code}"])
            except Exception as exc:
                return ToolResult(source="securitytrails_subdomains", query=target,
                                  success=False, errors=[str(exc)])

        subdomains = data.get("subdomains", [])[:max_results]
        total = data.get("subdomain_count", len(subdomains))

        hits = [
            EvidenceHit(
                entity=f"{s}.{target}", entity_type="subdomain",
                title=f"{s}.{target}",
                summary=f"Subdomain discovered via SecurityTrails passive DNS: {s}.{target}",
                confidence=0.85,
                timestamp=_utc_now(),
                raw={"subdomain": s, "fqdn": f"{s}.{target}"},
            )
            for s in subdomains
        ]

        return ToolResult(
            source="securitytrails_subdomains", query=target,
            success=True, hits=hits,
            metadata={"total_known": total, "returned": len(hits)},
        )


class SecurityTrailsDNSHistoryTool(BaseTool):
    info = ToolInfo(
        name="securitytrails_dns_history",
        description=(
            "Retrieves historical DNS records showing past A, MX, NS records with first/last seen dates. "
            "Reveals past hosting providers, IP changes, and infrastructure history."
        ),
        supported_target_types=["domain", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 10, **kwargs: Any) -> ToolResult:
        key = self.settings.securitytrails_api_key
        if not key:
            return _missing_key("securitytrails_dns_history", target)

        record_type = kwargs.get("record_type", "a")  # a, aaaa, mx, ns, txt, cname
        hits: list[EvidenceHit] = []

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            for rtype in [record_type] if record_type != "all" else ["a", "mx", "ns"]:
                try:
                    resp = await client.get(
                        f"{_BASE}/history/{target}/dns/{rtype}",
                        headers=_headers(key),
                    )
                    resp.raise_for_status()
                    data = resp.json()
                except Exception:
                    continue

                for record in (data.get("records") or [])[:max_results]:
                    values = record.get("values", [])
                    first_seen = record.get("first_seen", "")[:10]
                    last_seen = record.get("last_seen", "")[:10]
                    val_strs = [v.get("ip", v.get("hostname", v.get("value", ""))) for v in values[:5]]

                    summary = (
                        f"Historical {rtype.upper()} record for {target}: "
                        f"{', '.join(val_strs)}. "
                        f"Active: {first_seen} to {last_seen}."
                    )
                    hits.append(EvidenceHit(
                        entity=target, entity_type=f"dns_history_{rtype}",
                        title=f"{rtype.upper()}: {', '.join(val_strs[:2])}",
                        summary=summary, confidence=0.88,
                        timestamp=last_seen or _utc_now(),
                        raw=record,
                    ))

        return ToolResult(
            source="securitytrails_dns_history", query=target,
            success=True, hits=hits[:max_results],
            metadata={"record_count": len(hits)},
        )


class SecurityTrailsWhoisTool(BaseTool):
    info = ToolInfo(
        name="securitytrails_whois",
        description=(
            "Enhanced WHOIS with full registrant, admin, and technical contact details "
            "from SecurityTrails. Often includes data scrubbed from public WHOIS."
        ),
        supported_target_types=["domain", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        key = self.settings.securitytrails_api_key
        if not key:
            return _missing_key("securitytrails_whois", target)

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(
                    f"{_BASE}/domain/{target}/whois",
                    headers=_headers(key),
                )
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="securitytrails_whois", query=target,
                                  success=False,
                                  errors=[f"SecurityTrails error: {exc.response.status_code}"])
            except Exception as exc:
                return ToolResult(source="securitytrails_whois", query=target,
                                  success=False, errors=[str(exc)])

        registrar = data.get("registrar", "")
        created = (data.get("created_date") or "")[:10]
        expires = (data.get("expires_date") or "")[:10]
        updated = (data.get("updated_date") or "")[:10]
        nameservers = data.get("nameservers", [])
        contacts = data.get("contacts", [])

        contact_summaries = []
        for c in contacts[:3]:
            org = c.get("organization", "")
            name = c.get("name", "")
            email = c.get("email", "")
            ctype = c.get("type", "")
            contact_summaries.append(
                f"{ctype}: {name or org}" + (f" <{email}>" if email else "")
            )

        summary = (
            f"WHOIS for {target}. Registrar: {registrar}. "
            f"Created: {created}. Expires: {expires}. Updated: {updated}. "
            + (f"NS: {', '.join(nameservers[:3])}. " if nameservers else "")
            + (f"Contacts: {'; '.join(contact_summaries)}." if contact_summaries else "")
        )

        return ToolResult(
            source="securitytrails_whois", query=target, success=True,
            hits=[EvidenceHit(
                entity=target, entity_type="whois_enhanced",
                title=f"WHOIS: {target}",
                summary=summary, confidence=0.88,
                timestamp=updated or _utc_now(),
                raw=data,
            )],
            metadata={"registrar": registrar, "created": created, "expires": expires},
        )
