"""
NumVerify — live phone number validation and carrier lookup.
Free tier: 100 requests/month at https://numverify.com
Set OSINT_NUMVERIFY_API_KEY in .env after registering.

Returns: country, carrier, line type, location, international/national formats.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "http://apilayer.net/api/validate"
_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _strip(number: str) -> str:
    """Remove spaces, dashes, parens — keep leading + and digits."""
    return "".join(c for c in number if c.isdigit() or c == "+")


class NumVerifyTool(BaseTool):
    info = ToolInfo(
        name="numverify",
        description=(
            "NumVerify — live phone number validation: carrier, line type, country, "
            "and location. Free tier 100 requests/month at https://numverify.com"
        ),
        supported_target_types=["phone"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "phone",
        max_results: int = 1,
        **kwargs: Any,
    ) -> ToolResult:
        api_key = getattr(self.settings, "numverify_api_key", None)
        if not api_key:
            return ToolResult(
                source="numverify", query=target, success=False,
                errors=["OSINT_NUMVERIFY_API_KEY not set. Register free at https://numverify.com"],
            )

        number = _strip(target)

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(
                    _BASE,
                    params={
                        "access_key": api_key,
                        "number": number,
                        "country_code": "",
                        "format": 1,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="numverify", query=target, success=False,
                    errors=[f"NumVerify HTTP {exc.response.status_code}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="numverify", query=target, success=False,
                    errors=[f"NumVerify error: {exc}"],
                )

        # API-level errors
        if not data.get("valid") and data.get("error"):
            err = data["error"]
            code = err.get("code", "")
            msg  = err.get("info", str(err))
            if code in (101, 102):
                return ToolResult(source="numverify", query=target, success=False,
                                  errors=[f"NumVerify API key invalid: {msg}"])
            if code == 210:
                return ToolResult(source="numverify", query=target, success=True, hits=[],
                                  metadata={"note": f"NumVerify: {msg}"})
            return ToolResult(source="numverify", query=target, success=False,
                              errors=[f"NumVerify error {code}: {msg}"])

        if not data.get("valid"):
            return ToolResult(
                source="numverify", query=target, success=True, hits=[],
                metadata={"note": f"NumVerify: number '{target}' is not valid."},
            )

        country      = data.get("country_name", "")
        country_code = data.get("country_code", "")
        location     = data.get("location", "")
        carrier      = data.get("carrier", "")
        line_type    = data.get("line_type", "")
        intl_fmt     = data.get("international_format", target)
        local_fmt    = data.get("local_format", "")

        parts = []
        if carrier:
            parts.append(f"Carrier: {carrier}")
        if line_type:
            parts.append(f"Line type: {line_type}")
        if country:
            parts.append(f"Country: {country} ({country_code})")
        if location:
            parts.append(f"Location: {location}")
        if local_fmt:
            parts.append(f"Local format: {local_fmt}")

        summary = ". ".join(parts) if parts else f"Valid number: {intl_fmt}"

        hit = EvidenceHit(
            entity=intl_fmt,
            entity_type="phone",
            title=f"NumVerify: {intl_fmt}",
            summary=summary,
            confidence=0.9,
            source_url="https://numverify.com",
            timestamp=_utc_now(),
            raw=data,
        )

        return ToolResult(
            source="numverify",
            query=target,
            success=True,
            hits=[hit],
            metadata={
                "carrier":    carrier,
                "line_type":  line_type,
                "country":    country,
                "location":   location,
            },
        )
