"""
FullContact tool — person identity resolution and enrichment.
Free tier: 500 matches/month at https://www.fullcontact.com/developer
Resolves email → full name, social profiles, employment, demographics.
Set OSINT_FULLCONTACT_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.fullcontact.com/v3"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class FullContactTool(BaseTool):
    info = ToolInfo(
        name="fullcontact",
        description=(
            "FullContact identity enrichment — resolves email, name, or phone to a "
            "unified person profile: social handles, employment, location, demographics. "
            "Free: 500 matches/month. Register at https://www.fullcontact.com/developer"
        ),
        supported_target_types=["person", "email", "phone"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "person",
        max_results: int = 5, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "fullcontact_api_key", None)
        if not api_key:
            return ToolResult(
                source="fullcontact", query=target, success=False,
                errors=["OSINT_FULLCONTACT_API_KEY not set. Register free at https://www.fullcontact.com/developer"],
            )

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        # Build lookup payload based on target type
        if target_type == "email":
            payload: dict[str, Any] = {"email": target}
        elif target_type == "phone":
            payload = {"phone": target}
        else:
            # person: name lookup
            parts = target.split()
            if len(parts) >= 2:
                payload = {
                    "name": {
                        "given": parts[0],
                        "family": " ".join(parts[1:]),
                    }
                }
            else:
                payload = {"name": {"full": target}}

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.post(f"{_BASE}/person.enrich", json=payload, headers=headers)
                if resp.status_code == 404:
                    return ToolResult(source="fullcontact", query=target, success=True, hits=[],
                                      metadata={"note": "No FullContact record found."})
                if resp.status_code == 204:
                    return ToolResult(source="fullcontact", query=target, success=True, hits=[],
                                      metadata={"note": "FullContact: no data for this identifier."})
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 401:
                    msg = "FullContact: Invalid API key. Check OSINT_FULLCONTACT_API_KEY in .env"
                elif status == 403:
                    msg = "FullContact: Access denied — check your plan at fullcontact.com/developer"
                elif status == 429:
                    msg = "FullContact: Rate limit reached (500 matches/month on free tier)"
                else:
                    msg = f"FullContact HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="fullcontact", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="fullcontact", query=target, success=False,
                                  errors=[f"FullContact error: {exc}"])

        full_name = data.get("fullName", target)
        age = data.get("age", "")
        gender = data.get("gender", "")
        location = (data.get("location") or "")
        title = data.get("title", "")
        org = data.get("organization", "")

        # Social profiles
        social_profiles = data.get("details", {}).get("profiles", {})
        social_links: list[str] = []
        for platform, profile_data in (social_profiles or {}).items():
            if isinstance(profile_data, dict):
                url = profile_data.get("url", "")
                username = profile_data.get("username", "")
                if url:
                    social_links.append(f"{platform}: {url}")
                elif username:
                    social_links.append(f"{platform}: @{username}")

        # Employment history
        employment = data.get("details", {}).get("employment", []) or []
        current_jobs: list[str] = []
        for job in employment[:3]:
            if isinstance(job, dict):
                jname = job.get("name", "")
                jtitle = job.get("title", "")
                if job.get("current") and (jname or jtitle):
                    current_jobs.append(f"{jtitle} at {jname}".strip(" at"))

        # Education
        education = data.get("details", {}).get("education", []) or []
        schools: list[str] = [e.get("name", "") for e in education[:2]
                               if isinstance(e, dict) and e.get("name")]

        # Emails / phones from details
        emails_found = [
            e.get("value", "") for e in (data.get("details", {}).get("emails", []) or [])
            if isinstance(e, dict)
        ]
        phones_found = [
            p.get("value", "") for p in (data.get("details", {}).get("phones", []) or [])
            if isinstance(p, dict)
        ]

        summary_parts = [f"FullContact profile: {full_name}."]
        if age:
            summary_parts.append(f"Age: {age}.")
        if gender:
            summary_parts.append(f"Gender: {gender}.")
        if location:
            summary_parts.append(f"Location: {location}.")
        if current_jobs:
            summary_parts.append(f"Current role(s): {'; '.join(current_jobs)}.")
        elif title and org:
            summary_parts.append(f"Role: {title} at {org}.")
        if emails_found:
            summary_parts.append(f"Emails: {', '.join(filter(None, emails_found[:3]))}.")
        if phones_found:
            summary_parts.append(f"Phones: {', '.join(filter(None, phones_found[:2]))}.")
        if social_links:
            summary_parts.append(f"Social profiles: {'; '.join(social_links[:5])}.")
        if schools:
            summary_parts.append(f"Education: {', '.join(schools)}.")

        confidence = 0.80 if full_name != target else 0.55

        return ToolResult(
            source="fullcontact", query=target, success=True,
            hits=[EvidenceHit(
                entity=full_name,
                entity_type="person",
                title=f"FullContact: {full_name}",
                summary=" ".join(summary_parts),
                confidence=confidence,
                source_url="https://www.fullcontact.com",
                timestamp=_utc_now(),
                raw=data,
            )],
            metadata={
                "full_name": full_name,
                "age": age,
                "gender": gender,
                "location": location,
                "social_profiles": social_links,
                "emails": emails_found,
                "phones": phones_found,
                "employment": current_jobs,
            },
        )
