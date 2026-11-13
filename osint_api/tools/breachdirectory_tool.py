"""
BreachDirectory — search data breaches by email, username, or password hash.
Free tier via their API (register at breachdirectory.org).
Returns: sources, hashed passwords, breach count.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://breachdirectory.p.rapidapi.com/"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class BreachDirectoryTool(BaseTool):
    info = ToolInfo(
        name="breachdirectory",
        description=(
            "BreachDirectory — searches known data breaches for email addresses or usernames. "
            "Returns breach sources, hashed credential exposure counts. "
            "Free tier available at breachdirectory.org."
        ),
        supported_target_types=["email", "username"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "email",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        api_key = self.settings.breachdirectory_api_key
        if not api_key:
            result.success = False
            result.errors.append(
                "OSINT_BREACHDIRECTORY_API_KEY not set. "
                "Subscribe free at https://rapidapi.com/rohan-patra/api/breachdirectory"
            )
            return result

        headers = {
            "X-RapidAPI-Key":  api_key,
            "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com",
            "Accept": "application/json",
        }

        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, headers=headers) as client:
                resp = await client.get(
                    _BASE,
                    params={"func": "auto", "term": target},
                )
                if resp.status_code == 404:
                    result.metadata = {"note": "No breach records found in BreachDirectory."}
                    return result
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"BreachDirectory HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"BreachDirectory error: {exc}")
            return result

        # API returns {"found": true/false, "result": [...], "size": N}
        if not data.get("found"):
            result.metadata = {"note": "No breach records found in BreachDirectory."}
            return result

        records = data.get("result") or []
        total   = data.get("size", len(records))

        # Deduplicate by normalised source name so "Stealer Logs" x7 collapses to one hit
        seen_sources: set[str] = set()
        stealer_count = 0

        for rec in records:
            if len(result.hits) >= max_results:
                break

            source    = rec.get("sources") or rec.get("source") or "Unknown breach"
            password  = rec.get("password") or rec.get("sha1") or ""
            has_pass  = bool(password)
            line      = rec.get("line") or ""

            if isinstance(source, list):
                source_str = ", ".join(source[:5])
            else:
                source_str = str(source)

            # Normalise source key for deduplication
            source_key = source_str.lower().strip()

            # Stealer log records are all the same type — keep one, count the rest
            is_stealer = "stealer" in source_key or "infostealer" in source_key
            if is_stealer:
                stealer_count += 1
                if stealer_count > 1:
                    continue  # already have one stealer entry

            if source_key in seen_sources:
                continue
            seen_sources.add(source_key)

            parts = ["Breach source(s): " + source_str]
            if has_pass:
                parts.append("Hashed password: exposed (truncated for safety)")
            if line:
                parts.append("Record line: " + line[:80])

            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="breach_record",
                title="Breach exposure: " + source_str[:60],
                summary=" | ".join(parts),
                confidence=0.85,
                source_url="https://breachdirectory.org",
                timestamp=ts,
                raw={k: v for k, v in rec.items() if k not in ("password", "sha1")},
            ))

        if stealer_count > 1:
            # Annotate the stealer hit with the actual count
            for hit in result.hits:
                if "stealer" in hit.title.lower():
                    hit.summary += f" | Total stealer log records: {stealer_count}"
                    break

        result.metadata = {
            "total_breach_records": total,
            "sources_note": "BreachDirectory free tier may truncate results.",
        }
        return result
