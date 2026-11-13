"""
HackerTarget tools — 3 tools, no API key required (rate-limited free tier).

Endpoints:
  hostsearch   — subdomain discovery with resolved IPs
  reverseip    — all domains hosted on the same IP (shared hosting OSINT)
  aslookup     — ASN info for an IP

Free tier: ~100 queries/day without key.
API docs: https://hackertarget.com/ip-tools/
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.hackertarget.com"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_lines(text: str) -> list[str]:
    return [l.strip() for l in text.strip().splitlines() if l.strip() and "error" not in l.lower()]


class HackerTargetHostSearchTool(BaseTool):
    info = ToolInfo(
        name="hackertarget_hostsearch",
        description="Discovers subdomains and their resolved IPs via HackerTarget. Free, no key.",
        supported_target_types=["domain", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 20, **kwargs: Any) -> ToolResult:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/hostsearch/", params={"q": target})
                resp.raise_for_status()
                text = resp.text
            except Exception as exc:
                return ToolResult(source="hackertarget_hostsearch", query=target,
                                  success=False, errors=[str(exc)])

        if "API count exceeded" in text:
            return ToolResult(source="hackertarget_hostsearch", query=target,
                              success=False, errors=["HackerTarget daily limit exceeded."])

        lines = _parse_lines(text)[:max_results]
        hits: list[EvidenceHit] = []
        for line in lines:
            parts = line.split(",")
            host = parts[0].strip() if parts else line
            ip = parts[1].strip() if len(parts) > 1 else ""
            hits.append(EvidenceHit(
                entity=host, entity_type="subdomain",
                title=host,
                summary=f"Subdomain: {host}" + (f" → {ip}" if ip else ""),
                confidence=0.80,
                timestamp=_utc_now(),
                raw={"host": host, "ip": ip},
            ))

        return ToolResult(
            source="hackertarget_hostsearch", query=target,
            success=True, hits=hits,
            metadata={"total": len(lines)},
        )


class HackerTargetReverseIPTool(BaseTool):
    info = ToolInfo(
        name="hackertarget_reverseip",
        description=(
            "Finds all domains hosted on the same IP address (reverse IP lookup). "
            "Essential for shared-hosting OSINT — identifies related infrastructure."
        ),
        supported_target_types=["ip", "domain", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "ip",
                  max_results: int = 50, **kwargs: Any) -> ToolResult:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/reverseiplookup/", params={"q": target})
                resp.raise_for_status()
                text = resp.text
            except Exception as exc:
                return ToolResult(source="hackertarget_reverseip", query=target,
                                  success=False, errors=[str(exc)])

        if "API count exceeded" in text:
            return ToolResult(source="hackertarget_reverseip", query=target,
                              success=False, errors=["HackerTarget daily limit exceeded."])

        domains = _parse_lines(text)[:max_results]
        hits = [
            EvidenceHit(
                entity=d, entity_type="shared_hosting_domain",
                title=d,
                summary=f"Domain {d} shares the same IP as {target}.",
                confidence=0.75,
                timestamp=_utc_now(),
                raw={"domain": d, "shared_ip": target},
            )
            for d in domains
        ]

        return ToolResult(
            source="hackertarget_reverseip", query=target,
            success=True, hits=hits,
            metadata={"domains_on_ip": len(domains)},
        )


class HackerTargetASLookupTool(BaseTool):
    info = ToolInfo(
        name="hackertarget_aslookup",
        description="ASN information for an IP via HackerTarget. Free, no key.",
        supported_target_types=["ip", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "ip",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/aslookup/", params={"q": target})
                resp.raise_for_status()
                text = resp.text.strip()
            except Exception as exc:
                return ToolResult(source="hackertarget_aslookup", query=target,
                                  success=False, errors=[str(exc)])

        if not text or "error" in text.lower():
            return ToolResult(source="hackertarget_aslookup", query=target,
                              success=True, hits=[], metadata={"note": text})

        return ToolResult(
            source="hackertarget_aslookup", query=target, success=True,
            hits=[EvidenceHit(
                entity=target, entity_type="asn_info",
                title=f"ASN for {target}",
                summary=f"ASN lookup for {target}: {text}",
                confidence=0.85,
                timestamp=_utc_now(),
                raw={"raw": text},
            )],
            metadata={"raw": text},
        )
