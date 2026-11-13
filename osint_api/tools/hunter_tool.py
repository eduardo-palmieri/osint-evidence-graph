"""
Hunter.io tool — domain email finder and email verifier.
Free tier: 25 searches/month at https://hunter.io/api-keys
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.hunter.io/v2"
_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class HunterTool(BaseTool):
    info = ToolInfo(
        name="hunter",
        description=(
            "Queries Hunter.io to find email addresses on a domain and verify emails. "
            "Free tier: 25 searches/month. Get key at https://hunter.io/api-keys"
        ),
        supported_target_types=["domain", "email", "org"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "domain",
        max_results: int = 10, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "hunter_api_key", None)
        if not api_key:
            return ToolResult(
                source="hunter", query=target, success=False,
                errors=["OSINT_HUNTER_API_KEY not set. Get free key at https://hunter.io/api-keys"],
            )

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            if target_type == "email":
                return await self._verify_email(client, target, api_key)
            else:
                # Strip leading www. for domain search
                domain = target.lstrip("www.").split("/")[0]
                return await self._domain_search(client, domain, api_key, max_results)

    async def _domain_search(
        self, client: httpx.AsyncClient, domain: str, api_key: str, max_results: int
    ) -> ToolResult:
        try:
            resp = await client.get(
                f"{_BASE}/domain-search",
                params={"domain": domain, "limit": min(max_results, 10), "api_key": api_key},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
        except Exception as exc:
            return ToolResult(source="hunter", query=domain, success=False,
                              errors=[f"Hunter.io error: {exc}"])

        emails = data.get("emails", [])
        organization = data.get("organization", domain)
        pattern = data.get("pattern", "")
        hits: list[EvidenceHit] = []

        for e in emails[:max_results]:
            addr = e.get("value", "")
            fname = e.get("first_name", "")
            lname = e.get("last_name", "")
            position = e.get("position", "")
            confidence = (e.get("confidence", 50) or 50) / 100
            name = f"{fname} {lname}".strip() or addr
            summary = f"Email {addr} at {organization}"
            if position:
                summary += f" — {position}"
            hits.append(EvidenceHit(
                entity=addr,
                entity_type="email",
                title=name,
                summary=summary,
                confidence=round(confidence, 2),
                source_url=f"https://hunter.io/search/{domain}",
                timestamp=_utc_now(),
                raw=e,
            ))

        return ToolResult(
            source="hunter", query=domain, success=True, hits=hits,
            metadata={
                "organization": organization,
                "pattern": pattern,
                "total_emails": data.get("total", 0),
            },
        )

    async def _verify_email(
        self, client: httpx.AsyncClient, email: str, api_key: str
    ) -> ToolResult:
        try:
            resp = await client.get(
                f"{_BASE}/email-verifier",
                params={"email": email, "api_key": api_key},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
        except Exception as exc:
            return ToolResult(source="hunter", query=email, success=False,
                              errors=[f"Hunter.io error: {exc}"])

        status = data.get("status", "unknown")
        score = data.get("score", 0) or 0
        mx = data.get("mx_records", False)
        disposable = data.get("disposable", False)
        summary = (
            f"Hunter.io verification for {email}: status={status}, score={score}/100. "
            f"MX records: {'yes' if mx else 'no'}. Disposable: {'yes' if disposable else 'no'}."
        )
        return ToolResult(
            source="hunter", query=email, success=True,
            hits=[EvidenceHit(
                entity=email,
                entity_type="email",
                title=f"Email verification: {email}",
                summary=summary,
                confidence=score / 100,
                timestamp=_utc_now(),
                raw=data,
            )],
        )
