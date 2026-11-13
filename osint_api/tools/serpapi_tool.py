"""
SerpApi tool — multi-engine web search (Google, Bing, DuckDuckGo, Yahoo, Yandex).
Free tier: 100 searches/month at https://serpapi.com
Fans out to all 5 engines in parallel, deduplicates by URL, and ranks by cross-engine frequency.
Set OSINT_SERPAPI_API_KEY in .env after registering.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://serpapi.com/search.json"
_TIMEOUT = httpx.Timeout(25.0, connect=10.0)

# Engines to query — ordered by OSINT relevance
_ENGINES = ["google", "bing", "duckduckgo", "yahoo", "yandex"]

# Generic tool/aggregator sites that rank for any IP/domain but contain no specific intel
_GENERIC_TOOL_DOMAINS = {
    # IP lookup aggregators
    "iplocationtools.com", "ipscore.me", "ip-checker.info", "whatismyipaddress.com",
    "ipinfo.io", "ipaddress.com", "ip-address.org", "ipwhois.io", "ipapi.co",
    "ipgeolocation.io", "freegeoip.app", "db-ip.com", "ip2location.com",
    "dnschecker.org", "mxtoolbox.com", "centralops.net", "network-tools.com",
    "hackertarget.com", "infobyip.com", "iptrackeronline.com", "showmyip.com",
    "ipaddressguide.com", "ultratools.com", "ipvoid.com", "ipfingerprints.com",
    "ping.eu", "tracemyip.org", "maxmind.com", "ipdata.co", "abstractapi.com",
    "ipregistry.co", "ipstack.com", "ipqualityscore.com", "fraudguard.io",
    # Generic WHOIS / DNS tools
    "whois.com", "whois.domaintools.com", "who.is", "lookup.icann.org",
    "whoisfreaks.com", "registrar-whois.com", "nslookup.io", "checkwhois.com",
    # People-finder / name aggregator sites
    "whitepages.com", "spokeo.com", "beenverified.com", "intelius.com",
    "fastpeoplesearch.com", "truepeoplesearch.com", "radaris.com",
    # Baby name / name meaning sites
    "behindthename.com", "mamanatural.com", "momjunction.com", "parabebes.com",
    # Generic SEO / search tools
    "semrush.com", "similarweb.com", "alexa.com",
    # Generic homepages that appear for any domain query
    "yahoo.com", "wikipedia.org", "linkedin.com", "facebook.com",
    "twitter.com", "instagram.com", "youtube.com",
    # Other noise sites seen in domain queries
    "wsj.com", "iheart.com", "verisign.com", "karma.domains",
    # Google product pages that bleed into queries
    "google.com", "google.co.uk",
}

# Per-target-type engine selection (avoid wasting credits on irrelevant engines)
_ENGINE_MAP: dict[str, list[str]] = {
    "ip":       ["google", "bing", "duckduckgo"],
    "domain":   ["google", "bing", "duckduckgo", "yahoo"],
    "email":    ["google", "bing", "duckduckgo"],
    "username": ["google", "bing", "duckduckgo", "yandex"],
    "person":   ["google", "bing", "duckduckgo", "yahoo", "yandex"],
    "org":      ["google", "bing", "duckduckgo", "yahoo"],
    "cve":      ["google", "bing", "duckduckgo"],
    "phone":    ["google", "bing"],
    "query":    ["google", "bing", "duckduckgo", "yahoo", "yandex"],
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_query(target: str, target_type: str) -> str:
    """Wrap target in OSINT-optimized query syntax."""
    if target_type == "email":
        return f'"{target}"'
    if target_type == "username":
        return f'"{target}" site:twitter.com OR site:reddit.com OR site:github.com OR site:instagram.com'
    if target_type == "phone":
        return f'"{target}"'
    if target_type == "ip":
        return f'"{target}" threat OR abuse OR scan OR attack OR geolocation'
    if target_type == "domain":
        apex = target[4:] if target.startswith("www.") else target
        return f'"{apex}" infrastructure OR hosting OR whois OR company OR owner OR employees OR headquarters'
    if target_type == "cve":
        return f'{target} exploit OR vulnerability OR patch OR PoC'
    if target_type == "person":
        return f'"{target}"'
    if target_type == "org":
        return f'"{target}" company OR organization OR scandal OR breach OR executive'
    return target


async def _search_engine(
    client: httpx.AsyncClient,
    engine: str,
    query: str,
    api_key: str,
    num: int,
) -> list[dict]:
    """Query one engine, return list of {title, url, snippet, engine}."""
    params: dict[str, Any] = {
        "engine": engine,
        "q": query,
        "api_key": api_key,
        "num": num,
    }
    # Engine-specific param overrides
    if engine == "yahoo":
        params["p"] = params.pop("q")   # Yahoo uses 'p' not 'q'
    if engine == "yandex":
        params["text"] = params.pop("q")

    try:
        resp = await client.get(_BASE, params=params, timeout=_TIMEOUT)
        if resp.status_code != 200:
            return []
        data = resp.json()
    except Exception:
        return []

    results: list[dict] = []
    for r in data.get("organic_results", []):
        url = r.get("link") or r.get("url", "")
        if not url:
            continue
        results.append({
            "title":   r.get("title", ""),
            "url":     url,
            "snippet": r.get("snippet") or r.get("description", ""),
            "engine":  engine,
            "position": r.get("position", 99),
        })
    return results


def _deduplicate_and_rank(all_results: list[dict], max_results: int) -> list[dict]:
    """
    Deduplicate by normalized URL domain+path.
    Rank: results appearing in more engines score higher.
    Within same score, lower average position wins.
    """
    seen: dict[str, dict] = {}   # normalized_url → merged result

    for r in all_results:
        try:
            parsed = urlparse(r["url"])
            raw_netloc = parsed.netloc.lower()
            netloc = raw_netloc[4:] if raw_netloc.startswith("www.") else raw_netloc
            key = (parsed.netloc + parsed.path).rstrip("/").lower()
        except Exception:
            netloc = ""
            key = r["url"].lower()

        if any(netloc == d or netloc.endswith("." + d) for d in _GENERIC_TOOL_DOMAINS):
            continue

        if key not in seen:
            seen[key] = {**r, "engines": [r["engine"]], "positions": [r["position"]]}
        else:
            if r["engine"] not in seen[key]["engines"]:
                seen[key]["engines"].append(r["engine"])
            seen[key]["positions"].append(r["position"])
            # Prefer longer snippet
            if len(r.get("snippet", "")) > len(seen[key].get("snippet", "")):
                seen[key]["snippet"] = r["snippet"]
                seen[key]["title"] = r["title"]

    ranked = sorted(
        seen.values(),
        key=lambda x: (-len(x["engines"]), sum(x["positions"]) / len(x["positions"])),
    )
    return ranked[:max_results]


class SerpApiTool(BaseTool):
    info = ToolInfo(
        name="serpapi",
        description=(
            "Multi-engine web search via SerpApi — queries Google, Bing, DuckDuckGo, "
            "Yahoo, and Yandex in parallel, deduplicates results, and ranks by "
            "cross-engine frequency. 100 free searches/month. "
            "Register at https://serpapi.com"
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
        api_key = getattr(self.settings, "serpapi_api_key", None)
        if not api_key:
            return ToolResult(
                source="serpapi", query=target, success=False,
                errors=["OSINT_SERPAPI_API_KEY not set. Register free at https://serpapi.com"],
            )

        engines = _ENGINE_MAP.get(target_type, _ENGINES)
        query = _build_query(target, target_type)
        per_engine = min(max_results, 10)

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            tasks = [
                _search_engine(client, engine, query, api_key, per_engine)
                for engine in engines
            ]
            results_per_engine = await asyncio.gather(*tasks, return_exceptions=True)

        all_results: list[dict] = []
        engines_hit: list[str] = []
        for engine, res in zip(engines, results_per_engine):
            if isinstance(res, list) and res:
                all_results.extend(res)
                engines_hit.append(engine)

        if not all_results:
            return ToolResult(
                source="serpapi", query=target, success=True, hits=[],
                metadata={"note": "No web results found across all engines.", "query": query},
            )

        ranked = _deduplicate_and_rank(all_results, max_results)

        # For exact-match target types (email, phone), require results to appear
        # in at least 2 engines OR be in the top 3 positions of one engine.
        # This suppresses fuzzy-fallback noise when the target has no real web presence.
        if target_type in ("email", "phone"):
            ranked = [
                r for r in ranked
                if len(r["engines"]) >= 2 or min(r["positions"]) <= 3
            ]

        if not ranked:
            return ToolResult(
                source="serpapi", query=target, success=True, hits=[],
                metadata={"note": "No high-confidence web results found.", "query": query},
            )

        hits: list[EvidenceHit] = []
        for r in ranked:
            engine_list = ", ".join(r["engines"])
            cross_engine_boost = len(r["engines"]) / len(engines)
            confidence = round(min(0.85, 0.55 + cross_engine_boost * 0.30), 2)

            summary = f"{r['title']}. {r['snippet']}".strip()
            if len(r["engines"]) > 1:
                summary += f" [Found in: {engine_list}]"

            hits.append(EvidenceHit(
                entity=target,
                entity_type="web_result",
                title=r["title"],
                summary=summary[:500],
                confidence=confidence,
                source_url=r["url"],
                timestamp=_utc_now(),
                raw=r,
            ))

        return ToolResult(
            source="serpapi", query=target, success=True, hits=hits,
            metadata={
                "engines_queried": engines,
                "engines_with_results": engines_hit,
                "total_raw_results": len(all_results),
                "deduplicated": len(ranked),
                "query_used": query,
            },
        )
