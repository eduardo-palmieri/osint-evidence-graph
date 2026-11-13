"""
Wikipedia OSINT tool — searches and retrieves article summaries.
Uses the Wikipedia REST API (no key required).
Covers: persons, organizations, events, locations, geopolitical incidents.
"""
from __future__ import annotations

import re
import httpx
from datetime import datetime, timezone

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_SEARCH_URL  = "https://en.wikipedia.org/w/api.php"
_SUMMARY_URL = "https://en.wikipedia.org/api/rest_v1/page/summary/{title}"
_HEADERS     = {"User-Agent": "OSINT-LLM/1.0 (https://github.com/local-osint; osint-research@local) python-httpx"}

# Common name particles that are not identifying on their own
_NAME_PARTICLES = {"da", "de", "do", "dos", "das", "di", "del", "della", "van",
                   "von", "bin", "bint", "al", "el", "la", "le", "of", "the"}


def _looks_like_person_name(text: str) -> bool:
    """True if text looks like a human name (2-5 words, mostly alphabetic, no special chars)."""
    words = text.strip().split()
    if not (2 <= len(words) <= 6):
        return False
    if any(c in text for c in "/@#$%^&*()[]{}|<>"):
        return False
    # At least 2 non-particle words
    significant = [w for w in words if w.lower() not in _NAME_PARTICLES and len(w) > 1]
    return len(significant) >= 2


def _name_match_score(target: str, article_title: str) -> int:
    """
    Returns how many significant name words from target appear in article_title.
    Ignores particles (da, de, von, etc.) and short words.
    Uses accent-insensitive comparison via lowercasing.
    """
    import unicodedata

    def normalize(s: str) -> str:
        # Strip accents for comparison: Inácio → inacio, Luiz → luiz
        nfkd = unicodedata.normalize("NFKD", s.lower())
        return "".join(c for c in nfkd if not unicodedata.combining(c))

    target_words = {
        normalize(w) for w in re.split(r"[\s\-]", target)
        if len(w) > 2 and w.lower() not in _NAME_PARTICLES
    }
    title_words = {
        normalize(w) for w in re.split(r"[\s\-]", article_title)
    }
    return len(target_words & title_words)


class WikipediaTool(BaseTool):
    info = ToolInfo(
        name="wikipedia",
        description="Searches Wikipedia for summaries about persons, events, organizations, or locations.",
        supported_target_types=["query", "person", "org", "event", "location"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = datetime.now(timezone.utc).isoformat()

        # Detect if query looks like a person name even when target_type is "query"
        is_person_query = (target_type == "person") or (
            target_type == "query" and _looks_like_person_name(target)
        )

        # Significant words in the target (excluding particles)
        significant_target_words = [
            w for w in target.split()
            if len(w) > 2 and w.lower() not in _NAME_PARTICLES
        ]
        # Minimum match threshold:
        # - Short names (1-2 significant words): require ALL to appear in title
        # - Longer names (3+): require at least half — allows partial matches for middle names
        n = len(significant_target_words)
        if n <= 2:
            min_matches_required = n      # both "Giuliano" AND "Gallo" must be in the title
        else:
            min_matches_required = max(2, n // 2)

        try:
            async with httpx.AsyncClient(timeout=15, headers=_HEADERS) as client:
                # Step 1: full-text search to get candidate titles
                search_resp = await client.get(_SEARCH_URL, params={
                    "action":   "query",
                    "list":     "search",
                    "srsearch": f'"{target}"' if is_person_query else target,
                    "srlimit":  max_results * 3,   # fetch more to account for filtering
                    "format":   "json",
                })
                search_resp.raise_for_status()
                search_data = search_resp.json()

                all_titles = [
                    item["title"]
                    for item in search_data.get("query", {}).get("search", [])
                ]

                if not all_titles:
                    result.metadata = {"note": "No Wikipedia articles found"}
                    return result

                # Filter titles for person-like queries using match score
                if is_person_query and significant_target_words:
                    scored = [
                        (title, _name_match_score(target, title))
                        for title in all_titles
                    ]
                    # Keep only titles with enough matching words, sorted best-first
                    filtered = [
                        title for title, score in sorted(scored, key=lambda x: -x[1])
                        if score >= min_matches_required
                    ]
                    titles = filtered[:max_results] if filtered else all_titles[:max_results]
                else:
                    titles = all_titles[:max_results]

                # Step 2: fetch summary for each accepted title
                for title in titles:
                    try:
                        sum_resp = await client.get(
                            _SUMMARY_URL.format(title=title.replace(" ", "_")),
                        )
                        if sum_resp.status_code != 200:
                            continue
                        page = sum_resp.json()

                        extract = page.get("extract", "").strip()
                        if not extract:
                            continue

                        result.hits.append(EvidenceHit(
                            entity=title,
                            entity_type=target_type,
                            title=title,
                            summary=extract[:600],
                            confidence=0.80,
                            source_url=page.get("content_urls", {}).get("desktop", {}).get("page"),
                            timestamp=ts,
                            raw={
                                "title":       title,
                                "description": page.get("description", ""),
                                "extract":     extract[:1000],
                                "url":         page.get("content_urls", {}).get("desktop", {}).get("page"),
                                "categories":  page.get("categories", []),
                            },
                        ))
                    except Exception:
                        continue

            result.metadata = {"articles_found": len(result.hits)}

        except Exception as exc:
            result.success = False
            result.errors.append(str(exc))

        return result
