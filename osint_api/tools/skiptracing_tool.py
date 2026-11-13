"""
Skip Tracing Working API (ONEAPI via RapidAPI) — locate hard-to-find individuals.
Returns address history, phone numbers, relatives, associates.
Requires OSINT_RAPIDAPI_KEY.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://skip-tracing-working-api.p.rapidapi.com/"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _rapidapi_headers(key: str) -> dict:
    return {
        "X-RapidAPI-Key":  key,
        "X-RapidAPI-Host": "skip-tracing-working-api.p.rapidapi.com",
        "Accept": "application/json",
    }


class SkipTracingTool(BaseTool):
    info = ToolInfo(
        name="skiptracing",
        description=(
            "Skip Tracing API — locates hard-to-find individuals using public records. "
            "Returns address history, phone numbers, relatives, and associates. "
            "Requires OSINT_RAPIDAPI_KEY (subscribe at rapidapi.com/oneapi)."
        ),
        supported_target_types=["person", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "person",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        key = self.settings.rapidapi_key
        if not key:
            result.success = False
            result.errors.append("OSINT_RAPIDAPI_KEY not set.")
            return result

        # Parse name parts
        parts = target.strip().split()
        first = parts[0] if parts else target
        last  = parts[-1] if len(parts) > 1 else ""

        try:
            async with httpx.AsyncClient(
                timeout=_TIMEOUT,
                headers=_rapidapi_headers(key),
            ) as client:
                resp = await client.get(
                    _BASE,
                    params={"firstName": first, "lastName": last, "fullName": target},
                )
                if resp.status_code == 404:
                    result.metadata = {"note": "No skip tracing records found."}
                    return result
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"SkipTracing HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"SkipTracing error: {exc}")
            return result

        # Normalise — API may return a list or a dict with people/results key
        people = []
        if isinstance(data, list):
            people = data
        elif isinstance(data, dict):
            people = (
                data.get("people") or data.get("results") or
                data.get("persons") or data.get("data") or [data]
            )

        if not people:
            result.metadata = {"note": "No skip tracing records found."}
            return result

        for person in people[:max_results]:
            name      = person.get("name") or person.get("fullName") or target
            addresses = person.get("addresses") or person.get("address") or []
            phones    = person.get("phones") or person.get("phone") or []
            emails    = person.get("emails") or person.get("email") or []
            relatives = person.get("relatives") or person.get("associates") or []
            age       = person.get("age") or ""
            dob       = person.get("dob") or person.get("birthDate") or ""

            if isinstance(addresses, str):
                addresses = [addresses]
            if isinstance(phones, str):
                phones = [phones]
            if isinstance(emails, str):
                emails = [emails]

            summary_parts = [f"Name: {name}"]
            if age:
                summary_parts.append(f"Age: {age}")
            if dob:
                summary_parts.append(f"DOB: {dob}")
            if addresses:
                addr_strs = [a if isinstance(a, str) else a.get("address") or str(a) for a in addresses[:3]]
                summary_parts.append(f"Addresses: {' | '.join(addr_strs)}")
            if phones:
                ph_strs = [p if isinstance(p, str) else p.get("number") or str(p) for p in phones[:3]]
                summary_parts.append(f"Phones: {', '.join(ph_strs)}")
            if emails:
                em_strs = [e if isinstance(e, str) else e.get("email") or str(e) for e in emails[:3]]
                summary_parts.append(f"Emails: {', '.join(em_strs)}")
            if relatives:
                rel_strs = [r if isinstance(r, str) else r.get("name") or str(r) for r in relatives[:3]]
                summary_parts.append(f"Relatives/associates: {', '.join(rel_strs)}")

            result.hits.append(EvidenceHit(
                entity=name,
                entity_type="person",
                title=f"Skip Trace: {name}",
                summary=" | ".join(summary_parts),
                confidence=0.80,
                source_url="https://rapidapi.com/oneapi-oneapi-default/api/skip-tracing-working-api",
                timestamp=ts,
                raw=person,
            ))

        result.metadata = {"total_records": len(people)}
        return result
