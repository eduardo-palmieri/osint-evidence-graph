"""
Have I Been Pwned (HIBP) tool.

Two modes depending on whether an API key is configured:

  With key (OSINT_HIBP_API_KEY):
    GET /api/v3/breachedaccount/{email}  — full breach list for a specific email
    API key: $4/month — https://haveibeenpwned.com/API/Key

  Without key (free, always available):
    GET /api/v3/breaches                 — all known public breaches (500+)
    Matches the target email domain against breach affected domains.

Password check (always free, k-anonymity SHA-1 range lookup):
    GET https://api.pwnedpasswords.com/range/{first5chars}
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://haveibeenpwned.com/api/v3"
_TIMEOUT = httpx.Timeout(15.0, connect=8.0)
_USER_AGENT = "OSINT-LLM/0.2"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(api_key: str | None = None) -> dict[str, str]:
    h = {"user-agent": _USER_AGENT, "Accept": "application/json"}
    if api_key:
        h["hibp-api-key"] = api_key
    return h


class HIBPTool(BaseTool):
    info = ToolInfo(
        name="hibp",
        description=(
            "Checks Have I Been Pwned for email addresses appearing in data breaches. "
            "With an API key: exact per-email lookup. "
            "Without a key: matches the email domain against all known public breaches."
        ),
        supported_target_types=["email", "query"],
        requires_api_key=False,   # works without key (degraded mode)
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def _account_lookup(
        self,
        client: httpx.AsyncClient,
        email: str,
        api_key: str,
    ) -> list[dict[str, Any]]:
        url = f"{_BASE}/breachedaccount/{email}"
        params = {"truncateResponse": "false"}
        resp = await client.get(url, headers=_headers(api_key), params=params)
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        return resp.json()

    async def _domain_fallback(
        self,
        client: httpx.AsyncClient,
        email: str,
        max_results: int,
    ) -> list[dict[str, Any]]:
        """Search all known breaches for ones that include the email domain."""
        domain = email.split("@")[-1].lower() if "@" in email else email.lower()
        resp = await client.get(f"{_BASE}/breaches", headers=_headers())
        resp.raise_for_status()
        all_breaches = resp.json()
        return [
            b for b in all_breaches
            if domain in (b.get("Domain") or "").lower()
               or domain in (b.get("Name") or "").lower()
        ][:max_results]

    def _breach_hit(self, breach: dict[str, Any], email: str) -> EvidenceHit:
        name = breach.get("Name", "")
        title = breach.get("Title", name)
        domain = breach.get("Domain", "")
        breach_date = (breach.get("BreachDate") or "")[:10]
        pwn_count = breach.get("PwnCount", 0)
        data_classes = breach.get("DataClasses", [])
        description = breach.get("Description", "")
        is_sensitive = breach.get("IsSensitive", False)
        is_verified = breach.get("IsVerified", True)

        summary = (
            f"Breach: {title}."
            + (f" Domain: {domain}." if domain else "")
            + (f" Date: {breach_date}." if breach_date else "")
            + (f" Records exposed: {pwn_count:,}." if pwn_count else "")
            + (f" Data types: {', '.join(data_classes[:5])}." if data_classes else "")
            + (" SENSITIVE." if is_sensitive else "")
            + (" Unverified." if not is_verified else "")
        )

        return EvidenceHit(
            entity=email,
            entity_type="breach",
            title=title,
            summary=summary.strip(),
            confidence=0.90 if is_verified else 0.60,
            source_url=f"https://haveibeenpwned.com/account/{email}",
            timestamp=breach_date or _utc_now(),
            raw=breach,
        )

    async def run(
        self,
        target: str,
        target_type: str = "email",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        api_key = self.settings.hibp_api_key

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                if api_key:
                    breaches = await self._account_lookup(client, target, api_key)
                    mode = "account_lookup"
                else:
                    breaches = await self._domain_fallback(client, target, max_results)
                    mode = "domain_fallback"
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="hibp", query=target, success=False,
                    errors=[f"HIBP API error: {exc.response.status_code} {exc.response.text[:200]}"],
                )
            except Exception as exc:
                return ToolResult(source="hibp", query=target, success=False, errors=[str(exc)])

        hits = [self._breach_hit(b, target) for b in breaches[:max_results]]
        return ToolResult(
            source="hibp",
            query=target,
            success=True,
            hits=hits,
            metadata={
                "mode": mode,
                "total_breaches": len(breaches),
                "key_required_hint": "" if api_key else
                    "Set OSINT_HIBP_API_KEY for per-email lookup. Current mode: domain match only.",
            },
        )
