"""
VirusTotal URL scanner and subdomain enumerator.
Uses the existing VIRUSTOTAL_API_KEY.

Tools:
  vt_url        — Scan a URL for malware/phishing detection
  vt_subdomains — Enumerate subdomains for a domain via VirusTotal's passive DNS
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://www.virustotal.com/api/v3"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _vt_headers(key: str) -> dict[str, str]:
    return {"x-apikey": key}


class VTURLTool(BaseTool):
    info = ToolInfo(
        name="vt_url",
        description=(
            "Scans a URL through VirusTotal and returns malware/phishing detection stats "
            "from 80+ security engines. Uses your existing VirusTotal API key."
        ),
        supported_target_types=["query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(self, target: str, target_type: str = "query",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        key = self.settings.virustotal_api_key
        if not key:
            return ToolResult(source="vt_url", query=target, success=False,
                              errors=["OSINT_VIRUSTOTAL_API_KEY not set."])

        # VT URL ID is base64url of the URL
        url_id = base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                # First try to get existing analysis
                resp = await client.get(
                    f"{_BASE}/urls/{url_id}",
                    headers=_vt_headers(key),
                )
                if resp.status_code == 404:
                    # Submit for scanning
                    scan_resp = await client.post(
                        f"{_BASE}/urls",
                        headers={**_vt_headers(key), "Content-Type": "application/x-www-form-urlencoded"},
                        data=f"url={target}",
                    )
                    scan_resp.raise_for_status()
                    scan_id = scan_resp.json().get("data", {}).get("id", "")
                    return ToolResult(
                        source="vt_url", query=target, success=True, hits=[],
                        metadata={"status": "submitted", "scan_id": scan_id,
                                  "note": "URL submitted for scanning. Re-query in ~60s."},
                    )
                resp.raise_for_status()
                data = resp.json().get("data", {})
            except Exception as exc:
                return ToolResult(source="vt_url", query=target,
                                  success=False, errors=[str(exc)])

        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        categories = attrs.get("categories", {})
        final_url = attrs.get("final_url", target)
        title = attrs.get("title", "")
        last_analysis = (attrs.get("last_analysis_date") or 0)
        total = malicious + suspicious + harmless + undetected

        cat_str = ", ".join(set(categories.values()))[:100] if categories else ""
        summary = (
            f"VirusTotal URL analysis for {target}. "
            f"Detections: {malicious} malicious, {suspicious} suspicious / {total} engines. "
            + (f"Final URL: {final_url}. " if final_url != target else "")
            + (f"Title: {title}. " if title else "")
            + (f"Categories: {cat_str}." if cat_str else "")
        )

        confidence = min(0.50 + (malicious + suspicious * 0.5) / max(total, 1), 0.98)

        return ToolResult(
            source="vt_url", query=target, success=True,
            hits=[EvidenceHit(
                entity=target, entity_type="url_scan",
                title=f"URL: {malicious}/{total} detections",
                summary=summary, confidence=confidence,
                source_url=f"https://www.virustotal.com/gui/url/{url_id}",
                timestamp=_utc_now(),
                raw=attrs,
            )],
            metadata={"malicious": malicious, "suspicious": suspicious,
                      "total_engines": total},
        )


class VTSubdomainsTool(BaseTool):
    info = ToolInfo(
        name="vt_subdomains",
        description=(
            "Enumerates subdomains for a domain via VirusTotal's passive DNS corpus. "
            "Uses your existing VirusTotal API key."
        ),
        supported_target_types=["domain", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 20, **kwargs: Any) -> ToolResult:
        key = self.settings.virustotal_api_key
        if not key:
            return ToolResult(source="vt_subdomains", query=target, success=False,
                              errors=["OSINT_VIRUSTOTAL_API_KEY not set."])

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(
                    f"{_BASE}/domains/{target}/subdomains",
                    headers=_vt_headers(key),
                    params={"limit": min(max_results, 40)},
                )
                resp.raise_for_status()
                data = resp.json()
            except Exception as exc:
                return ToolResult(source="vt_subdomains", query=target,
                                  success=False, errors=[str(exc)])

        items = data.get("data", [])[:max_results]
        hits = [
            EvidenceHit(
                entity=item.get("id", ""), entity_type="subdomain",
                title=item.get("id", ""),
                summary=f"Subdomain {item.get('id','')} found in VirusTotal passive DNS for {target}.",
                confidence=0.80,
                source_url=f"https://www.virustotal.com/gui/domain/{item.get('id','')}",
                timestamp=_utc_now(),
                raw=item,
            )
            for item in items
        ]

        return ToolResult(
            source="vt_subdomains", query=target, success=True,
            hits=hits, metadata={"returned": len(hits)},
        )
