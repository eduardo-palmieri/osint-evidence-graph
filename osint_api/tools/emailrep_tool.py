"""
Emailrep.io tool — email reputation and risk scoring.
NOTE: Unauthenticated access is currently disabled.
Requires a free API key from https://emailrep.io/key
Set OSINT_EMAILREP_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://emailrep.io"
_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EmailRepTool(BaseTool):
    info = ToolInfo(
        name="emailrep",
        description=(
            "Queries Emailrep.io for email reputation, risk flags, breach status, and "
            "linked social profiles. Requires free API key from https://emailrep.io/key — "
            "set OSINT_EMAILREP_API_KEY in .env."
        ),
        supported_target_types=["email"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "email",
        max_results: int = 5, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "emailrep_api_key", None)
        headers: dict[str, str] = {
            "User-Agent": "OSINT-LLM/1.0 (osint-research@local)",
        }
        if api_key:
            headers["Key"] = api_key

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/{target}", headers=headers)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 429:
                    msg = (
                        "Emailrep.io requires an API key. "
                        "Register free at https://emailrep.io/key then set OSINT_EMAILREP_API_KEY in .env"
                    )
                else:
                    msg = f"Emailrep.io HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="emailrep", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="emailrep", query=target, success=False,
                                  errors=[f"Emailrep.io error: {exc}"])

        reputation = data.get("reputation", "unknown")
        suspicious = data.get("suspicious", False)
        references = data.get("references", 0)
        details = data.get("details", {})
        profiles = details.get("profiles", [])
        blacklisted = details.get("blacklisted", False)
        malicious_activity = details.get("malicious_activity", False)
        credentials_leaked = details.get("credentials_leaked", False)
        data_breach = details.get("data_breach", False)
        last_seen = details.get("last_seen", "")
        spam = details.get("spam", False)

        risk_flags: list[str] = []
        if suspicious:
            risk_flags.append("SUSPICIOUS")
        if blacklisted:
            risk_flags.append("BLACKLISTED")
        if malicious_activity:
            risk_flags.append("MALICIOUS_ACTIVITY")
        if credentials_leaked:
            risk_flags.append("CREDENTIALS_LEAKED")
        if data_breach:
            risk_flags.append("DATA_BREACH")
        if spam:
            risk_flags.append("SPAM")

        confidence_map = {"high": 0.88, "medium": 0.65, "low": 0.40, "none": 0.25}
        confidence = confidence_map.get(str(reputation).lower(), 0.50)

        summary_parts = [
            f"Emailrep.io: {target}.",
            f"Reputation: {reputation.upper()}.",
            f"References: {references}.",
            f"Risk flags: {', '.join(risk_flags)}." if risk_flags else "No risk flags.",
        ]
        if profiles:
            summary_parts.append(f"Linked profiles: {', '.join(profiles[:5])}.")
        if last_seen:
            summary_parts.append(f"Last seen: {last_seen}.")

        return ToolResult(
            source="emailrep", query=target, success=True,
            hits=[EvidenceHit(
                entity=target,
                entity_type="email",
                title=f"Email reputation: {reputation.upper()} — {target}",
                summary=" ".join(summary_parts),
                confidence=confidence,
                source_url=f"https://emailrep.io/{target}",
                timestamp=_utc_now(),
                raw=data,
            )],
            metadata={
                "reputation": reputation,
                "suspicious": suspicious,
                "risk_flags": risk_flags,
                "profiles": profiles,
                "credentials_leaked": credentials_leaked,
                "data_breach": data_breach,
            },
        )
