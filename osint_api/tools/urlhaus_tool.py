"""
URLhaus (abuse.ch) — malicious URL database.
Requires a free API key from https://auth.abuse.ch/
Supports IP, domain, and URL lookups.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_HOST_API = "https://urlhaus-api.abuse.ch/v1/host/"
_URL_API  = "https://urlhaus-api.abuse.ch/v1/url/"
_TIMEOUT  = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_headers(api_key: str | None) -> dict[str, str]:
    h = {
        "User-Agent": "OSINT-Research-Tool/1.0 (open-source; research use)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    if api_key:
        h["Auth-Key"] = api_key
    return h


class URLhausTool(BaseTool):
    info = ToolInfo(
        name="urlhaus",
        description=(
            "URLhaus (abuse.ch) — malicious URL database. Checks IPs, domains, and URLs "
            "against known malware distribution infrastructure. Requires OSINT_ABUSECH_API_KEY."
        ),
        supported_target_types=["ip", "domain", "url"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "domain",
        max_results: int = 10, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "abusech_api_key", None)
        if not api_key:
            return ToolResult(
                source="urlhaus", query=target, success=False,
                errors=["URLhaus requires OSINT_ABUSECH_API_KEY. Register free at https://auth.abuse.ch/"],
            )

        async with httpx.AsyncClient(timeout=_TIMEOUT, headers=_build_headers(api_key)) as client:
            try:
                if target_type == "url":
                    resp = await client.post(_URL_API, data={"url": target})
                else:
                    resp = await client.post(_HOST_API, data={"host": target})
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(source="urlhaus", query=target, success=False,
                                  errors=[f"URLhaus HTTP {exc.response.status_code}"])
            except Exception as exc:
                return ToolResult(source="urlhaus", query=target, success=False,
                                  errors=[f"URLhaus error: {exc}"])

        query_status = data.get("query_status", "")
        if query_status in ("no_results", "invalid_host", "invalid_url"):
            return ToolResult(source="urlhaus", query=target, success=True, hits=[],
                              metadata={"note": "No URLhaus records found."})

        hits: list[EvidenceHit] = []

        if target_type == "url":
            # Single URL result
            url_status = data.get("url_status", "")
            threat     = data.get("threat", "")
            tags       = data.get("tags") or []
            date_added = data.get("date_added", _utc_now())
            reporter   = data.get("reporter", "")
            url_id     = data.get("id", "")

            if url_status or threat:
                parts = []
                if url_status:
                    parts.append(f"Status: {url_status}")
                if threat:
                    parts.append(f"Threat: {threat}")
                if tags:
                    parts.append(f"Tags: {', '.join(tags[:5])}")
                if reporter:
                    parts.append(f"Reporter: {reporter}")

                hits.append(EvidenceHit(
                    entity=target,
                    entity_type="malicious_url",
                    title=f"URLhaus: {threat or url_status}",
                    summary=". ".join(parts),
                    confidence=0.86,
                    source_url=f"https://urlhaus.abuse.ch/url/{url_id}/",
                    timestamp=date_added,
                    raw=data,
                ))
        else:
            # Host result — list of URLs
            for url_rec in (data.get("urls") or [])[:max_results]:
                url        = url_rec.get("url", "")
                url_status = url_rec.get("url_status", "")
                threat     = url_rec.get("threat", "")
                tags       = url_rec.get("tags") or []
                date_added = url_rec.get("date_added", _utc_now())
                url_id     = url_rec.get("id", "")

                parts = [f"URL: {url}"]
                if url_status:
                    parts.append(f"Status: {url_status}")
                if threat:
                    parts.append(f"Threat: {threat}")
                if tags:
                    parts.append(f"Tags: {', '.join(tags[:5])}")

                hits.append(EvidenceHit(
                    entity=url or target,
                    entity_type="malicious_url",
                    title=f"URLhaus: {threat or url_status or 'malicious URL'} on {target}",
                    summary=". ".join(parts),
                    confidence=0.86,
                    source_url=f"https://urlhaus.abuse.ch/url/{url_id}/",
                    timestamp=date_added,
                    raw=url_rec,
                ))

        if not hits:
            return ToolResult(source="urlhaus", query=target, success=True, hits=[],
                              metadata={"note": "URLhaus: no malicious URLs found for this host."})

        return ToolResult(
            source="urlhaus", query=target, success=True, hits=hits,
            metadata={"total_urls": len(data.get("urls") or [1])},
        )
