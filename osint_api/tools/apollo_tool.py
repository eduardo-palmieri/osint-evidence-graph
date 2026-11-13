"""
Apollo.io tool — professional profile and company enrichment.
Free tier: 50 credits/month at https://www.apollo.io
Enriches by email or name+company. Returns title, employer, LinkedIn, phone.
Set OSINT_APOLLO_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.apollo.io/api/v1"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ApolloTool(BaseTool):
    info = ToolInfo(
        name="apollo",
        description=(
            "Apollo.io professional enrichment — resolves email or name to job title, "
            "employer, LinkedIn URL, phone, and company details. "
            "Free: 50 credits/month. Register at https://www.apollo.io"
        ),
        supported_target_types=["person", "email", "org"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "person",
        max_results: int = 5, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "apollo_api_key", None)
        if not api_key:
            return ToolResult(
                source="apollo", query=target, success=False,
                errors=["OSINT_APOLLO_API_KEY not set. Register free at https://www.apollo.io"],
            )

        headers = {
            "Content-Type": "application/json",
            "Cache-Control": "no-cache",
            "X-Api-Key": api_key,
        }

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                if target_type == "email":
                    payload: dict[str, Any] = {"email": target}
                    resp = await client.post(f"{_BASE}/people/match", json=payload, headers=headers)
                elif target_type == "org":
                    # Search for organization
                    payload = {"q_organization_name": target, "per_page": max_results}
                    resp = await client.post(f"{_BASE}/organizations/search", json=payload, headers=headers)
                else:
                    # person: split name and search
                    parts = target.split()
                    payload = {
                        "first_name": parts[0] if parts else target,
                        "last_name": " ".join(parts[1:]) if len(parts) > 1 else "",
                    }
                    resp = await client.post(f"{_BASE}/people/match", json=payload, headers=headers)

                if resp.status_code == 404:
                    return ToolResult(source="apollo", query=target, success=True, hits=[],
                                      metadata={"note": "No Apollo record found."})
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 401:
                    msg = "Apollo.io: Invalid API key. Check OSINT_APOLLO_API_KEY in .env"
                elif status == 422:
                    msg = "Apollo.io: Cannot match — insufficient identifying information provided"
                elif status == 429:
                    msg = "Apollo.io: Rate limit reached (50 credits/month on free tier)"
                else:
                    msg = f"Apollo HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="apollo", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="apollo", query=target, success=False,
                                  errors=[f"Apollo error: {exc}"])

        hits: list[EvidenceHit] = []

        if target_type == "org":
            orgs = data.get("organizations") or []
            for org in orgs[:max_results]:
                name = org.get("name", "")
                domain = org.get("primary_domain", "")
                industry = org.get("industry", "")
                city = org.get("city", "")
                country = org.get("country", "")
                employees = org.get("estimated_num_employees", "")
                linkedin = org.get("linkedin_url", "")
                website = org.get("website_url", "")
                summary = (
                    f"Apollo.io org: {name}. Domain: {domain}. Industry: {industry}. "
                    f"Location: {city}, {country}. Est. employees: {employees}."
                )
                hits.append(EvidenceHit(
                    entity=name, entity_type="organization",
                    title=f"Apollo: {name}",
                    summary=summary, confidence=0.80,
                    source_url=linkedin or website or "https://www.apollo.io",
                    timestamp=_utc_now(), raw=org,
                ))
            return ToolResult(source="apollo", query=target, success=True, hits=hits,
                              metadata={"total": len(orgs)})

        # Person match response
        person = data.get("person") or data
        if not person or not isinstance(person, dict):
            return ToolResult(source="apollo", query=target, success=True, hits=[],
                              metadata={"note": "Apollo returned no person match."})

        full_name = person.get("name", target)
        title = person.get("title", "")
        org_name = person.get("organization_name", "") or (
            (person.get("organization") or {}).get("name", "")
        )
        linkedin = person.get("linkedin_url", "")
        city = person.get("city", "")
        country = person.get("country", "")
        email = person.get("email", "")
        phone = person.get("phone", "") or (
            (person.get("phone_numbers") or [{}])[0].get("sanitized_number", "")
        )
        seniority = person.get("seniority", "")
        departments = person.get("departments", [])

        summary_parts = [f"Apollo profile: {full_name}."]
        if title and org_name:
            summary_parts.append(f"Role: {title} at {org_name}.")
        elif title:
            summary_parts.append(f"Title: {title}.")
        if city or country:
            summary_parts.append(f"Location: {', '.join(filter(None, [city, country]))}.")
        if email:
            summary_parts.append(f"Email: {email}.")
        if phone:
            summary_parts.append(f"Phone: {phone}.")
        if linkedin:
            summary_parts.append(f"LinkedIn: {linkedin}.")
        if seniority:
            summary_parts.append(f"Seniority: {seniority}.")
        if departments:
            summary_parts.append(f"Departments: {', '.join(departments[:3])}.")

        # Only return a hit if Apollo actually enriched the record with useful data.
        # A match with only the name and no title/org/location/contact is not useful.
        has_enrichment = any([title, org_name, city, country, email, phone, linkedin, seniority])
        if not has_enrichment:
            return ToolResult(
                source="apollo", query=target, success=True, hits=[],
                metadata={"note": "Apollo matched the name but returned no enrichment data (title, org, location, contact)."},
            )

        hits.append(EvidenceHit(
            entity=full_name, entity_type="person",
            title="Apollo: " + full_name + (" — " + title + " at " + org_name if title and org_name else ""),
            summary=" ".join(summary_parts),
            confidence=0.82,
            source_url=linkedin or "https://www.apollo.io",
            timestamp=_utc_now(), raw=person,
        ))

        return ToolResult(
            source="apollo", query=target, success=True, hits=hits,
            metadata={
                "full_name": full_name, "title": title, "org_name": org_name,
                "linkedin": linkedin, "email": email, "phone": phone,
            },
        )
