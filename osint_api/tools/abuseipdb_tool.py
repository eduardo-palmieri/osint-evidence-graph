"""
AbuseIPDB tool — crowdsourced IP abuse reports and confidence scoring.

Complements Shodan/Censys (infrastructure data) with reputation data:
  - Abuse confidence score 0–100 (100 = definitely malicious)
  - Categories: port scan, web attack, brute force, DDoS, etc.
  - Recent report count and last reported date

Free API key: https://www.abuseipdb.com/api (register free, 1000 checks/day)
Set: OSINT_ABUSEIPDB_API_KEY in .env
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.abuseipdb.com/api/v2"
_TIMEOUT = httpx.Timeout(15.0, connect=8.0)

# AbuseIPDB category IDs → human-readable labels
_CATEGORIES = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders",
    4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death",
    7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy",
    10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
    13: "VPN IP", 14: "Port Scan", 15: "Hacking",
    16: "SQL Injection", 17: "Spoofing", 18: "Brute-Force",
    19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack",
    22: "SSH", 23: "IoT Targeted",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AbuseIPDBTool(BaseTool):
    info = ToolInfo(
        name="abuseipdb",
        description=(
            "Queries AbuseIPDB for crowdsourced abuse reports on an IP address. "
            "Returns abuse confidence score (0-100), attack categories, and recent report history. "
            "Free API key required (1000 checks/day)."
        ),
        supported_target_types=["ip", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "ip",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        api_key = self.settings.abuseipdb_api_key
        if not api_key:
            return ToolResult(
                source="abuseipdb", query=target, success=False,
                errors=[
                    "OSINT_ABUSEIPDB_API_KEY not set. "
                    "Get a free key at https://www.abuseipdb.com/api"
                ],
            )

        headers = {"Key": api_key, "Accept": "application/json"}
        params = {"ipAddress": target, "maxAgeInDays": "90", "verbose": ""}

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/check", headers=headers, params=params)
                resp.raise_for_status()
                data = resp.json().get("data", {})
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="abuseipdb", query=target, success=False,
                    errors=[f"AbuseIPDB error: {exc.response.status_code} {exc.response.text[:200]}"],
                )
            except Exception as exc:
                return ToolResult(source="abuseipdb", query=target, success=False, errors=[str(exc)])

        confidence = data.get("abuseConfidenceScore", 0)
        total_reports = data.get("totalReports", 0)
        distinct_users = data.get("numDistinctUsers", 0)
        last_reported = (data.get("lastReportedAt") or "")[:10]
        country = data.get("countryCode", "")
        isp = data.get("isp", "")
        usage_type = data.get("usageType", "")
        domain = data.get("domain", "")
        is_whitelisted = data.get("isWhitelisted", False)
        is_tor = data.get("isTor", False)
        categories_raw = data.get("reports", [])

        # Gather unique attack categories from recent reports
        category_ids: set[int] = set()
        for report in categories_raw[:20]:
            for cat_id in (report.get("categories") or []):
                category_ids.add(cat_id)
        category_labels = [_CATEGORIES.get(c, f"cat_{c}") for c in sorted(category_ids)]

        # Risk level from confidence score
        if confidence >= 80:
            risk = "HIGH"
        elif confidence >= 40:
            risk = "MEDIUM"
        elif confidence > 0:
            risk = "LOW"
        else:
            risk = "NONE"

        summary_parts = [
            f"AbuseIPDB report for {target}.",
            f"Abuse confidence: {confidence}% ({risk} risk).",
            f"Total reports: {total_reports} from {distinct_users} users." if total_reports else "No reports found.",
            f"Last reported: {last_reported}." if last_reported else None,
            f"Country: {country}." if country else None,
            f"ISP: {isp}." if isp else None,
            f"Usage type: {usage_type}." if usage_type else None,
            f"Domain: {domain}." if domain else None,
            f"Attack categories: {', '.join(category_labels)}." if category_labels else None,
            "Whitelisted." if is_whitelisted else None,
            "Tor exit node." if is_tor else None,
        ]
        summary = " ".join(p for p in summary_parts if p)

        hit = EvidenceHit(
            entity=target,
            entity_type="ip",
            title=f"{target} — {confidence}% abuse confidence",
            summary=summary,
            confidence=min(0.50 + confidence / 200, 0.95),
            source_url=f"https://www.abuseipdb.com/check/{target}",
            timestamp=last_reported or _utc_now(),
            raw=data,
        )

        return ToolResult(
            source="abuseipdb",
            query=target,
            success=True,
            hits=[hit],
            metadata={
                "abuse_confidence": confidence,
                "risk_level": risk,
                "total_reports": total_reports,
                "is_tor": is_tor,
            },
        )
