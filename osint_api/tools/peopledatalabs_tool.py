"""
People Data Labs (PDL) tool — person enrichment API.
Free tier: 100 credits/month at https://www.peopledatalabs.com
Supports lookup by email, name, phone, or social profile URL.
Set OSINT_PDL_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.peopledatalabs.com/v5"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class PeopleDataLabsTool(BaseTool):
    info = ToolInfo(
        name="peopledatalabs",
        description=(
            "People Data Labs person enrichment — resolves email, name, or phone to a "
            "full profile: employment history, social handles, location, education. "
            "Free tier: 100 credits/month. Register at https://www.peopledatalabs.com"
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
        api_key = getattr(self.settings, "pdl_api_key", None)
        if not api_key:
            return ToolResult(
                source="peopledatalabs", query=target, success=False,
                errors=["OSINT_PDL_API_KEY not set. Register free at https://www.peopledatalabs.com"],
            )

        params: dict[str, str] = {"api_key": api_key}
        if target_type == "email":
            params["email"] = target
        elif target_type == "phone":
            params["phone"] = target
        else:
            # person: try name enrichment
            parts = target.split()
            if len(parts) >= 2:
                params["first_name"] = parts[0]
                params["last_name"] = " ".join(parts[1:])
            else:
                params["name"] = target

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/person/enrich", params=params)
                if resp.status_code == 404:
                    return ToolResult(
                        source="peopledatalabs", query=target, success=True, hits=[],
                        metadata={"note": "No PDL record found for this target."},
                    )
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 401:
                    msg = "PDL: Invalid API key. Check OSINT_PDL_API_KEY in .env"
                elif status == 402:
                    msg = "PDL: Free credit limit reached (100/month). Upgrade at peopledatalabs.com"
                else:
                    msg = f"PDL HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="peopledatalabs", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="peopledatalabs", query=target, success=False,
                                  errors=[f"PDL error: {exc}"])

        person = data.get("data") or data
        if not person:
            return ToolResult(source="peopledatalabs", query=target, success=True, hits=[],
                              metadata={"note": "PDL returned empty data."})

        # Extract key fields
        full_name = person.get("full_name", target)
        job_title = person.get("job_title", "")
        job_company = person.get("job_company_name", "")
        location = person.get("location_name", "")
        country = person.get("location_country", "")
        linkedin = person.get("linkedin_url", "")
        twitter = person.get("twitter_url", "")
        github = person.get("github_url", "")
        emails = person.get("emails", [])
        phones = person.get("phone_numbers", [])
        education = person.get("education", [])
        experience = person.get("experience", [])
        industries = person.get("industry", "")
        likelihood = person.get("likelihood", 0)

        summary_parts: list[str] = [f"PDL profile for {full_name}."]
        if job_title and job_company:
            summary_parts.append(f"Current role: {job_title} at {job_company}.")
        elif job_title:
            summary_parts.append(f"Title: {job_title}.")
        if location:
            summary_parts.append(f"Location: {location}, {country}.")
        if emails:
            email_list = [e.get("address", "") if isinstance(e, dict) else str(e) for e in emails[:3]]
            summary_parts.append(f"Emails: {', '.join(filter(None, email_list))}.")
        if phones:
            phone_list = [p.get("number", "") if isinstance(p, dict) else str(p) for p in phones[:2]]
            summary_parts.append(f"Phones: {', '.join(filter(None, phone_list))}.")
        if linkedin:
            summary_parts.append(f"LinkedIn: {linkedin}.")
        if twitter:
            summary_parts.append(f"Twitter: {twitter}.")
        if github:
            summary_parts.append(f"GitHub: {github}.")
        if education:
            schools = [e.get("school", {}).get("name", "") if isinstance(e, dict) else "" for e in education[:2]]
            schools = [s for s in schools if s]
            if schools:
                summary_parts.append(f"Education: {', '.join(schools)}.")
        if experience:
            prev = [f"{e.get('title', {}).get('name', '')} at {e.get('company', {}).get('name', '')}"
                    for e in experience[:2] if isinstance(e, dict)]
            prev = [p for p in prev if p.strip(" at")]
            if prev:
                summary_parts.append(f"Experience: {'; '.join(prev)}.")

        confidence = min(0.92, 0.50 + (likelihood or 0) * 0.05)

        hits = [EvidenceHit(
            entity=full_name,
            entity_type="person",
            title=f"PDL: {full_name}" + (f" — {job_title} at {job_company}" if job_title and job_company else ""),
            summary=" ".join(summary_parts),
            confidence=confidence,
            source_url=linkedin or "https://www.peopledatalabs.com",
            timestamp=_utc_now(),
            raw=person,
        )]

        return ToolResult(
            source="peopledatalabs", query=target, success=True, hits=hits,
            metadata={
                "full_name": full_name,
                "job_title": job_title,
                "job_company": job_company,
                "location": location,
                "linkedin": linkedin,
                "emails": [e.get("address", "") if isinstance(e, dict) else str(e) for e in emails],
                "industries": industries,
                "likelihood": likelihood,
            },
        )
