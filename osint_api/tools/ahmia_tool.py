"""
Ahmia dark web search — queries ahmia.fi (clearnet) for .onion mentions of a target.
No API key required. No Tor required — Ahmia exposes a clearnet search frontend.
Useful for finding credential leaks, forum mentions, ransomware postings, and
dark web chatter referencing a domain, email, person, or organization.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://ahmia.fi/search/"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_results(html: str, max_results: int) -> list[dict[str, str]]:
    """Extract result blocks from Ahmia HTML response."""
    results: list[dict[str, str]] = []

    blocks = re.findall(r'<li[^>]*class="result"[^>]*>(.*?)</li>', html, re.DOTALL)

    for block in blocks[:max_results]:
        # Title text from inside <h4>
        title_m = re.search(r'<h4[^>]*>(.*?)</h4>', block, re.DOTALL)
        title = re.sub(r'<[^>]+>', '', title_m.group(1)).strip() if title_m else ""
        # Collapse repeated whitespace
        title = re.sub(r'\s+', ' ', title).strip()

        # .onion address from <cite> (most reliable) or redirect_url param
        cite_m = re.search(r'<cite>([a-z2-7]{16,56}\.onion[^<]*)</cite>', block)
        if cite_m:
            onion_url = "http://" + cite_m.group(1).strip()
        else:
            redir_m = re.search(r'redirect_url=(http://[^"&]+)', block)
            onion_url = redir_m.group(1) if redir_m else ""

        # Last-seen timestamp
        ts_m = re.search(r'data-timestamp="([^"]+)"', block)
        last_seen = ts_m.group(1) if ts_m else ""

        # Description / snippet
        desc_m = re.search(r'<p[^>]*>(.*?)</p>', block, re.DOTALL)
        description = re.sub(r'<[^>]+>', '', desc_m.group(1)).strip() if desc_m else ""

        if title or onion_url:
            results.append({
                "title": title or "(no title)",
                "url": onion_url,
                "description": description,
                "last_seen": last_seen,
            })

    return results


class AhmiaTool(BaseTool):
    info = ToolInfo(
        name="ahmia",
        description=(
            "Ahmia dark web search — queries ahmia.fi (clearnet) for .onion site mentions "
            "of a target. No Tor or API key required. Finds credential leaks, ransomware "
            "postings, dark web forum discussions, and hidden services referencing the target."
        ),
        supported_target_types=["domain", "email", "person", "org", "username", "query"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        query = f'"{target}"'

        try:
            async with httpx.AsyncClient(
                timeout=_TIMEOUT,
                headers={"User-Agent": _UA},
                follow_redirects=True,
            ) as client:
                # f14cc3 is a CSRF-style token Ahmia requires for search results
                resp = await client.get(_BASE, params={"q": query, "f14cc3": "f0fa10"})
                resp.raise_for_status()
                html = resp.text
        except httpx.HTTPStatusError as exc:
            return ToolResult(
                source="ahmia", query=target, success=False,
                errors=[f"HTTP {exc.response.status_code}: {exc.response.reason_phrase or 'error'}"],
            )
        except Exception as exc:
            msg = str(exc) or type(exc).__name__
            return ToolResult(source="ahmia", query=target, success=False, errors=[msg])

        # Check for no-results page
        if "No results" in html or "Nothing found" in html or 'class="result"' not in html:
            return ToolResult(
                source="ahmia", query=target, success=True, hits=[],
                metadata={"note": "No dark web results found for this target.", "query": query},
            )

        parsed = _parse_results(html, max_results)

        hits: list[EvidenceHit] = []
        for r in parsed:
            summary = r["title"]
            if r["description"]:
                summary += f". {r['description'][:300]}"

            hits.append(EvidenceHit(
                entity=target,
                entity_type="darkweb_result",
                title=r["title"],
                summary=summary.strip(),
                confidence=0.65,
                source_url=r["url"] or None,
                timestamp=r.get("last_seen") or _utc_now(),
                raw=r,
            ))

        return ToolResult(
            source="ahmia",
            query=target,
            success=True,
            hits=hits,
            metadata={
                "query": query,
                "results_found": len(hits),
                "note": "URLs are .onion addresses — require Tor Browser to visit directly.",
            },
        )
