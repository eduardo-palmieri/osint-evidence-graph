"""
Serper.dev tool — fast Google search API.
Free tier: 2,500 searches on signup at https://serper.dev
Fastest Google SERP provider (~100ms). Complements SerpApi as a Google-only fallback.
Returns organic results, news, and knowledge graph data.
Set OSINT_SERPER_API_KEY in .env after registering.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

import httpx

from urllib.parse import urlparse

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_SEARCH_URL = "https://google.serper.dev/search"
_NEWS_URL   = "https://google.serper.dev/news"
_TIMEOUT = httpx.Timeout(15.0, connect=10.0)

_GENERIC_TOOL_DOMAINS = {
    "iplocationtools.com", "ipscore.me", "ip-checker.info", "whatismyipaddress.com",
    "ipinfo.io", "ipaddress.com", "ip-address.org", "ipwhois.io", "ipapi.co",
    "ipgeolocation.io", "freegeoip.app", "db-ip.com", "ip2location.com",
    "dnschecker.org", "mxtoolbox.com", "centralops.net", "network-tools.com",
    "hackertarget.com", "infobyip.com", "iptrackeronline.com", "showmyip.com",
    "ipaddressguide.com", "ultratools.com", "ipvoid.com", "ipfingerprints.com",
    "ping.eu", "tracemyip.org", "maxmind.com", "ipdata.co", "abstractapi.com",
    "ipregistry.co", "ipstack.com", "ipqualityscore.com", "fraudguard.io",
    "whois.com", "whois.domaintools.com", "who.is", "lookup.icann.org",
    "whoisfreaks.com", "registrar-whois.com",
    "semrush.com", "similarweb.com", "alexa.com",
}


def _is_generic(url: str) -> bool:
    try:
        netloc = urlparse(url).netloc.lower().lstrip("www.")
        return netloc in _GENERIC_TOOL_DOMAINS
    except Exception:
        return False


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_query(target: str, target_type: str) -> str:
    if target_type == "email":
        return f'"{target}"'
    if target_type == "username":
        return f'"{target}" social profile'
    if target_type == "person":
        return f'"{target}"'
    if target_type == "org":
        return f'"{target}"'
    if target_type == "domain":
        return f'site:{target} OR "{target}"'
    if target_type == "ip":
        return f'"{target}" threat OR abuse OR scan OR attack OR report'
    if target_type == "cve":
        return f'{target} exploit vulnerability'
    if target_type == "phone":
        return f'"{target}"'
    return target


class SerperTool(BaseTool):
    info = ToolInfo(
        name="serper",
        description=(
            "Serper.dev — fastest Google search API (~100ms). "
            "Returns organic results, news snippets, and knowledge graph data. "
            "2,500 free searches on signup. Register at https://serper.dev"
        ),
        supported_target_types=["person", "org", "domain", "email", "username",
                                 "ip", "phone", "cve", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "query",
        max_results: int = 10, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "serper_api_key", None)
        if not api_key:
            return ToolResult(
                source="serper", query=target, success=False,
                errors=["OSINT_SERPER_API_KEY not set. Register free at https://serper.dev (2,500 free searches)"],
            )

        query = _build_query(target, target_type)
        headers = {
            "X-API-KEY": api_key,
            "Content-Type": "application/json",
        }
        payload = {"q": query, "num": min(max_results, 10)}

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                # Run organic search and news search in parallel
                search_task = client.post(_SEARCH_URL, json=payload, headers=headers)
                news_task   = client.post(_NEWS_URL,   json={**payload, "num": 5}, headers=headers)
                search_resp, news_resp = await asyncio.gather(search_task, news_task,
                                                               return_exceptions=True)
            except Exception as exc:
                return ToolResult(source="serper", query=target, success=False,
                                  errors=[f"Serper error: {exc}"])

        hits: list[EvidenceHit] = []

        # Process organic results
        if not isinstance(search_resp, Exception) and search_resp.status_code == 200:
            data = search_resp.json()

            # Knowledge graph — high-value structured entity info
            kg = data.get("knowledgeGraph") or {}
            if kg:
                kg_title = kg.get("title", "")
                kg_type  = kg.get("type", "")
                kg_desc  = kg.get("description", "")
                kg_url   = kg.get("website", "") or kg.get("descriptionLink", "")
                attribs  = kg.get("attributes", {})
                attrib_str = " | ".join(f"{k}: {v}" for k, v in list(attribs.items())[:6])
                summary = f"[Knowledge Graph] {kg_title} ({kg_type}). {kg_desc}"
                if attrib_str:
                    summary += f" | Attributes: {attrib_str}"
                hits.append(EvidenceHit(
                    entity=target,
                    entity_type="knowledge_graph",
                    title=f"Google KG: {kg_title}",
                    summary=summary[:500],
                    confidence=0.88,
                    source_url=kg_url,
                    timestamp=_utc_now(),
                    raw=kg,
                ))

            # Organic results
            for r in data.get("organic", [])[:max_results]:
                title   = r.get("title", "")
                snippet = r.get("snippet", "")
                url     = r.get("link", "")
                if _is_generic(url):
                    continue
                hits.append(EvidenceHit(
                    entity=target,
                    entity_type="web_result",
                    title=title,
                    summary=f"[Google] {title}. {snippet}".strip(),
                    confidence=0.70,
                    source_url=url,
                    timestamp=_utc_now(),
                    raw=r,
                ))

        elif not isinstance(search_resp, Exception):
            status = search_resp.status_code
            if status == 401:
                return ToolResult(source="serper", query=target, success=False,
                                  errors=["Serper: Invalid API key. Check OSINT_SERPER_API_KEY"])
            if status == 429:
                return ToolResult(source="serper", query=target, success=False,
                                  errors=["Serper: Free credits exhausted. Upgrade at serper.dev"])

        # News results
        if not isinstance(news_resp, Exception) and news_resp.status_code == 200:
            news_data = news_resp.json()
            for r in news_data.get("news", [])[:5]:
                title   = r.get("title", "")
                snippet = r.get("snippet", "")
                url     = r.get("link", "")
                date    = r.get("date", _utc_now())
                source  = r.get("source", "")
                if _is_generic(url):
                    continue
                hits.append(EvidenceHit(
                    entity=target,
                    entity_type="news_article",
                    title=title,
                    summary=f"[Google News / {source}] {title}. {snippet}".strip(),
                    confidence=0.72,
                    source_url=url,
                    timestamp=date,
                    raw=r,
                ))

        if not hits:
            return ToolResult(source="serper", query=target, success=True, hits=[],
                              metadata={"note": "No Google results found.", "query": query})

        return ToolResult(
            source="serper", query=target, success=True, hits=hits,
            metadata={"query_used": query, "total_hits": len(hits)},
        )
