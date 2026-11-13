"""
Babel X tool — REST API wrapper for the Babel Street Babel X OSINT platform.

Babel X is an enterprise OSINT platform specializing in multilingual open-source
intelligence, dark web monitoring, and threat intelligence across 200+ languages.

API docs:  https://babelstreet.com/babel-x  (enterprise access required)
Auth:      Bearer token (OSINT_BABELX_API_KEY)
Base URL:  https://api.babelstreet.com/v1   (set via OSINT_BABELX_URL)

Capabilities:
  - Multilingual search across social media, forums, dark web
  - Named entity recognition in 200+ languages
  - Sentiment analysis and threat scoring
  - Geospatial content filtering
  - Real-time monitoring and alerting

Note: Babel X requires an enterprise license. Contact Babel Street for API access.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_DEFAULT_BASE = "https://api.babelstreet.com/v1"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _make_hit(result: dict[str, Any], target: str) -> EvidenceHit:
    content = (result.get("content") or result.get("text") or result.get("body") or "")[:300]
    source = result.get("source") or result.get("platform") or "babelx"
    url = result.get("url") or result.get("link") or None
    author = result.get("author") or result.get("username") or ""
    language = result.get("language") or result.get("lang") or ""
    threat_score = result.get("threat_score") or result.get("risk_score") or 0
    sentiment = result.get("sentiment") or ""
    published = (result.get("published_at") or result.get("date") or "")[:10]
    entities = result.get("entities") or []

    summary_parts = [f"Source: {source}"]
    if language:
        summary_parts.append(f"Language: {language}")
    if author:
        summary_parts.append(f"Author: {author}")
    if threat_score:
        summary_parts.append(f"Threat score: {threat_score}")
    if sentiment:
        summary_parts.append(f"Sentiment: {sentiment}")
    if entities:
        ent_str = ", ".join(
            f"{e.get('type','?')}:{e.get('value','')}"
            for e in entities[:3]
        )
        summary_parts.append(f"Entities: {ent_str}")
    if content:
        summary_parts.append(f"Content: {content}")

    confidence = 0.7
    if threat_score and isinstance(threat_score, (int, float)):
        confidence = min(0.5 + float(threat_score) / 200, 0.95)

    return EvidenceHit(
        entity=author or target,
        entity_type="multilingual_content",
        title=f"[{source}] {content[:60]}",
        summary=" | ".join(summary_parts),
        confidence=confidence,
        source_url=url,
        timestamp=published or _utc_now(),
        raw=result,
    )


class BabelXTool(BaseTool):
    info = ToolInfo(
        name="babelx",
        description=(
            "Searches Babel X (Babel Street) enterprise OSINT platform for multilingual "
            "intelligence across social media, forums, and dark web in 200+ languages. "
            "Returns threat-scored content with named entity recognition and sentiment. "
            "Requires enterprise license (OSINT_BABELX_API_KEY)."
        ),
        supported_target_types=["person", "org", "domain", "ip", "query", "username"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    def _api_key(self) -> str | None:
        return getattr(self.settings, "babelx_api_key", None)

    def _base_url(self) -> str:
        return getattr(self.settings, "babelx_url", None) or _DEFAULT_BASE

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        api_key = self._api_key()
        if not api_key:
            return ToolResult(
                source="babelx", query=target, success=False,
                errors=[
                    "OSINT_BABELX_API_KEY not set. "
                    "Babel X requires an enterprise license from Babel Street: "
                    "https://babelstreet.com/babel-x"
                ],
            )

        base = self._base_url()
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        # Build search payload
        payload: dict[str, Any] = {
            "query": target,
            "limit": min(max_results, 25),
            "include_entities": True,
            "include_sentiment": True,
            "include_threat_score": True,
        }

        # Add type-specific filters
        if target_type == "person":
            payload["entity_type"] = "PERSON"
        elif target_type in ("org", "domain"):
            payload["entity_type"] = "ORGANIZATION"
        elif target_type == "ip":
            payload["entity_type"] = "IP_ADDRESS"

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.post(
                    f"{base}/search",
                    json=payload,
                    headers=headers,
                )
                if resp.status_code == 401:
                    return ToolResult(
                        source="babelx", query=target, success=False,
                        errors=["Babel X API 401 — check OSINT_BABELX_API_KEY"],
                    )
                if resp.status_code == 403:
                    return ToolResult(
                        source="babelx", query=target, success=False,
                        errors=["Babel X API 403 — insufficient license tier for this query"],
                    )
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="babelx", query=target, success=False,
                    errors=[f"Babel X API error {exc.response.status_code}: {exc.response.text[:200]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="babelx", query=target, success=False,
                    errors=[str(exc)],
                )

        results: list[dict] = []
        if isinstance(data, list):
            results = data
        elif isinstance(data, dict):
            results = (
                data.get("results") or data.get("items") or
                data.get("data") or data.get("documents") or []
            )

        if not results:
            return ToolResult(
                source="babelx", query=target, success=True, hits=[],
                metadata={"query": target},
            )

        hits = [_make_hit(r, target) for r in results[:max_results]]
        return ToolResult(
            source="babelx",
            query=target,
            success=True,
            hits=hits,
            metadata={"total": len(results), "query": target},
        )
