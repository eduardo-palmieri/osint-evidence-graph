"""
Unified web search tool — fans out to all configured providers in parallel,
merges results, deduplicates by URL, and ranks by cross-provider frequency.

Providers (in priority / confidence order):
  1. Bright Data SERP API  (OSINT_BRIGHTDATA_API_KEY)  — residential proxy, highest reliability
  2. SerpApi               (OSINT_SERPAPI_API_KEY)      — 5 engines: Google/Bing/DDG/Yahoo/Yandex
  3. Serper.dev            (OSINT_SERPER_API_KEY)       — Google only, fastest, includes Knowledge Graph

Any provider whose key is not set is skipped silently.
Results from all active providers are pooled, deduplicated, and ranked:
  - A URL found by 2 providers scores higher than one found by 1.
  - Within the same provider count, lower average position wins.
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

_TIMEOUT = httpx.Timeout(25.0, connect=10.0)

# Domains that rank for any query but carry no OSINT signal
_NOISE_DOMAINS = {
    # IP lookup aggregators
    "iplocationtools.com", "ipscore.me", "ip-checker.info", "whatismyipaddress.com",
    "ipinfo.io", "ipaddress.com", "ip-address.org", "ipwhois.io", "ipapi.co",
    "ipgeolocation.io", "freegeoip.app", "db-ip.com", "ip2location.com",
    "dnschecker.org", "mxtoolbox.com", "centralops.net", "network-tools.com",
    "hackertarget.com", "infobyip.com", "iptrackeronline.com", "showmyip.com",
    "ipaddressguide.com", "ultratools.com", "ipvoid.com", "ipfingerprints.com",
    "ping.eu", "tracemyip.org", "maxmind.com", "ipdata.co", "abstractapi.com",
    "ipregistry.co", "ipstack.com", "ipqualityscore.com", "fraudguard.io",
    # WHOIS / DNS tools
    "whois.com", "whois.domaintools.com", "who.is", "lookup.icann.org",
    "whoisfreaks.com", "registrar-whois.com", "nslookup.io", "checkwhois.com",
    # People-finder aggregators
    "whitepages.com", "spokeo.com", "beenverified.com", "intelius.com",
    "fastpeoplesearch.com", "truepeoplesearch.com", "radaris.com",
    # Baby name / name meaning sites
    "behindthename.com", "mamanatural.com", "momjunction.com", "parabebes.com",
    "nameberry.com", "babynames.com", "thebump.com", "bounty.com",
    "babycenter.com", "cafemom.com", "sheknows.com", "ohbabynames.com",
    # Generic SEO tools
    "semrush.com", "similarweb.com", "alexa.com",
    # High-volume homepages that appear for any query
    "yahoo.com", "wikipedia.org", "linkedin.com", "facebook.com",
    "twitter.com", "instagram.com", "youtube.com",
    # Other noise
    "wsj.com", "iheart.com", "verisign.com", "karma.domains",
    "google.com", "google.co.uk",
}

# Engines SerpApi fans out to per target type
_SERPAPI_ENGINE_MAP: dict[str, list[str]] = {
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


def _netloc(url: str) -> str:
    try:
        raw = urlparse(url).netloc.lower()
        return raw[4:] if raw.startswith("www.") else raw
    except Exception:
        return ""


def _is_noise(url: str) -> bool:
    nl = _netloc(url)
    return any(nl == d or nl.endswith("." + d) for d in _NOISE_DOMAINS)


def _url_key(url: str) -> str:
    try:
        p = urlparse(url)
        return (p.netloc + p.path).rstrip("/").lower()
    except Exception:
        return url.lower()


def _build_query(target: str, target_type: str) -> str:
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


# ── Provider adapters ────────────────────────────────────────────────────────

async def _query_brightdata(
    client: httpx.AsyncClient,
    api_key: str,
    zone: str,
    query: str,
    num: int,
) -> list[dict]:
    """
    Bright Data SERP API — Unified API (Bearer token form).
    Docs: https://docs.brightdata.com/scraping-automation/serp-api
    Response: { "organic": [ { "global_rank", "link", "title", "description" } ] }
    """
    import urllib.parse
    search_url = (
        "https://www.google.com/search?"
        + urllib.parse.urlencode({"q": query, "num": num, "hl": "en", "gl": "us"})
    )
    payload = {
        "zone": zone,
        "url": search_url,
        "format": "raw",
        "data_format": "parsed_light",
    }
    try:
        resp = await client.post(
            "https://api.brightdata.com/request",
            json=payload,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
    except Exception:
        return []

    results = []
    for i, r in enumerate(data.get("organic", []), start=1):
        url = r.get("link", "")
        if not url:
            continue
        results.append({
            "title":    r.get("title", ""),
            "url":      url,
            "snippet":  r.get("description", ""),
            "provider": "brightdata/google",
            "position": r.get("global_rank", i),
        })
    return results


async def _query_serpapi_engine(
    client: httpx.AsyncClient,
    engine: str,
    query: str,
    api_key: str,
    num: int,
) -> list[dict]:
    params: dict[str, Any] = {
        "engine": engine,
        "q": query,
        "api_key": api_key,
        "num": num,
    }
    if engine == "yahoo":
        params["p"] = params.pop("q")
    if engine == "yandex":
        params["text"] = params.pop("q")
    try:
        resp = await client.get("https://serpapi.com/search.json", params=params)
        if resp.status_code != 200:
            return []
        data = resp.json()
    except Exception:
        return []
    results = []
    for r in data.get("organic_results", []):
        url = r.get("link") or r.get("url", "")
        if not url:
            continue
        results.append({
            "title":    r.get("title", ""),
            "url":      url,
            "snippet":  r.get("snippet") or r.get("description", ""),
            "provider": f"serpapi/{engine}",
            "position": r.get("position", 99),
        })
    return results


async def _query_serpapi(
    client: httpx.AsyncClient,
    api_key: str,
    query: str,
    target_type: str,
    num: int,
) -> list[dict]:
    engines = _SERPAPI_ENGINE_MAP.get(target_type, ["google", "bing", "duckduckgo"])
    tasks = [_query_serpapi_engine(client, e, query, api_key, num) for e in engines]
    batches = await asyncio.gather(*tasks, return_exceptions=True)
    results = []
    for batch in batches:
        if isinstance(batch, list):
            results.extend(batch)
    return results


async def _query_serper(
    client: httpx.AsyncClient,
    api_key: str,
    query: str,
    num: int,
) -> list[dict]:
    headers = {"X-API-KEY": api_key, "Content-Type": "application/json"}
    payload = {"q": query, "num": min(num, 10)}
    results = []
    try:
        resp = await client.post("https://google.serper.dev/search",
                                  json=payload, headers=headers)
        if resp.status_code == 200:
            data = resp.json()
            for r in data.get("organic", []):
                url = r.get("link", "")
                if not url:
                    continue
                results.append({
                    "title":    r.get("title", ""),
                    "url":      url,
                    "snippet":  r.get("snippet", ""),
                    "provider": "serper/google",
                    "position": r.get("position", 99),
                })
            # Knowledge graph as a synthetic result
            kg = data.get("knowledgeGraph") or {}
            if kg and kg.get("website"):
                results.append({
                    "title":    f"[KG] {kg.get('title', '')}",
                    "url":      kg["website"],
                    "snippet":  kg.get("description", ""),
                    "provider": "serper/knowledge_graph",
                    "position": 0,
                })
    except Exception:
        pass
    return results


# ── Relevance filtering ──────────────────────────────────────────────────────

def _relevance_tokens(target: str, target_type: str) -> tuple[list[str], bool]:
    """
    Return (tokens, require_all) where:
    - tokens: lowercase strings to match against title+snippet+url
    - require_all: True = ALL tokens must match (AND), False = ANY token (OR)
    """
    if target_type == "email":
        local = target.split("@")[0].lower()
        # Require the full local part (e.g. "eduardo-palmieri") to appear verbatim,
        # OR require all individual tokens to appear (AND logic).
        # This prevents single-word name matches like "Eduardo's Enoteca".
        tokens = [t for t in local.replace("-", " ").replace(".", " ").replace("_", " ").split() if len(t) > 2]
        return tokens, True   # AND — all name parts must appear
    if target_type in ("person", "org"):
        return [w.lower() for w in target.split() if len(w) > 3], False  # OR
    if target_type in ("ip", "cve", "phone"):
        return [target.lower()], True   # exact match
    return [], False


def _is_relevant(result: dict, tokens: list[str], require_all: bool = False) -> bool:
    if not tokens:
        return True
    text = " ".join([
        result.get("title", ""),
        result.get("snippet", ""),
        result.get("url", ""),
    ]).lower()
    if require_all:
        return all(tok in text for tok in tokens)
    return any(tok in text for tok in tokens)


# ── Deduplication & ranking ──────────────────────────────────────────────────

def _merge_and_rank(
    all_results: list[dict], max_results: int,
    relevance_tokens: list[str] | None = None,
    require_all: bool = False,
) -> list[dict]:
    seen: dict[str, dict] = {}
    for r in all_results:
        if _is_noise(r["url"]):
            continue
        if relevance_tokens and not _is_relevant(r, relevance_tokens, require_all):
            continue
        key = _url_key(r["url"])
        if key not in seen:
            seen[key] = {**r, "providers": [r["provider"]], "positions": [r["position"]]}
        else:
            if r["provider"] not in seen[key]["providers"]:
                seen[key]["providers"].append(r["provider"])
            seen[key]["positions"].append(r["position"])
            if len(r.get("snippet", "")) > len(seen[key].get("snippet", "")):
                seen[key]["snippet"] = r["snippet"]
                seen[key]["title"]   = r["title"]
    ranked = sorted(
        seen.values(),
        key=lambda x: (-len(x["providers"]), sum(x["positions"]) / len(x["positions"])),
    )
    return ranked[:max_results]


# ── Tool ─────────────────────────────────────────────────────────────────────

class SearchTool(BaseTool):
    info = ToolInfo(
        name="search",
        description=(
            "Unified web search — fans out to all configured providers in parallel "
            "(Bright Data, SerpApi, Serper.dev), merges results, deduplicates by URL, "
            "and ranks by cross-provider frequency. Configure any subset of "
            "OSINT_BRIGHTDATA_API_KEY, OSINT_SERPAPI_API_KEY, OSINT_SERPER_API_KEY."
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
        settings = self.settings
        bd_key      = getattr(settings, "brightdata_api_key", None)
        bd_zone     = getattr(settings, "brightdata_zone", "serp_api")
        serpapi_key = getattr(settings, "serpapi_api_key", None)
        serper_key  = getattr(settings, "serper_api_key", None)

        active = [k for k in [bd_key, serpapi_key, serper_key] if k]
        if not active:
            return ToolResult(
                source="search", query=target, success=False,
                errors=["No search provider keys configured. Set at least one of "
                        "OSINT_BRIGHTDATA_API_KEY, OSINT_SERPAPI_API_KEY, OSINT_SERPER_API_KEY in .env"],
            )

        query = _build_query(target, target_type)
        per_provider = min(max_results, 10)

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            tasks = []
            provider_names = []

            if bd_key:
                tasks.append(_query_brightdata(client, bd_key, bd_zone, query, per_provider))
                provider_names.append("brightdata")
            if serpapi_key:
                tasks.append(_query_serpapi(client, serpapi_key, query, target_type, per_provider))
                provider_names.append("serpapi")
            if serper_key:
                tasks.append(_query_serper(client, serper_key, query, per_provider))
                provider_names.append("serper")

            batches = await asyncio.gather(*tasks, return_exceptions=True)

        all_results: list[dict] = []
        providers_hit: list[str] = []
        for name, batch in zip(provider_names, batches):
            if isinstance(batch, list) and batch:
                all_results.extend(batch)
                providers_hit.append(name)

        if not all_results:
            return ToolResult(
                source="search", query=target, success=True, hits=[],
                metadata={"note": "No web results found.", "query": query,
                          "providers_queried": provider_names},
            )

        rel_tokens, require_all = _relevance_tokens(target, target_type)
        ranked = _merge_and_rank(all_results, max_results, rel_tokens, require_all)

        # For exact-match types (email, phone) lightly filter noise:
        # require results seen by 2+ providers OR in top-10 position.
        # (Quoted email/phone queries already return very few results — don't over-filter.)
        if target_type in ("email", "phone"):
            ranked = [
                r for r in ranked
                if len(r["providers"]) >= 2 or min(r["positions"]) <= 10
            ]

        if not ranked:
            return ToolResult(
                source="search", query=target, success=True, hits=[],
                metadata={"note": "No high-confidence results after filtering.",
                          "query": query, "providers_queried": provider_names},
            )

        hits: list[EvidenceHit] = []
        total_providers = len(provider_names)
        for r in ranked:
            provider_list = ", ".join(r["providers"])
            cross_boost = len(r["providers"]) / max(total_providers, 1)
            confidence = round(min(0.90, 0.55 + cross_boost * 0.35), 2)

            summary = f"{r['title']}. {r['snippet']}".strip()
            if len(r["providers"]) > 1:
                summary += f" [Found by: {provider_list}]"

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
            source="search",
            query=target,
            success=True,
            hits=hits,
            metadata={
                "providers_queried": provider_names,
                "providers_with_results": providers_hit,
                "total_raw_results": len(all_results),
                "deduplicated": len(ranked),
                "query_used": query,
            },
        )
