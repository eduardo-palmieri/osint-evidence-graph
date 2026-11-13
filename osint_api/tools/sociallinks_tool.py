"""
Social Links tool — API wrapper for the Social Links OSINT platform.

Social Links provides social media profiling, username enrichment, and
digital footprint analysis across 500+ social networks.

API docs:  https://sociallinks.io/products/sl-api
Auth:      Bearer token (OSINT_SOCIALLINKS_API_KEY)
Base URL:  https://api.sociallinks.io  (v2)

Supported methods:
  POST /search/person   — find person profiles by name
  POST /search/email    — find accounts linked to email
  POST /search/phone    — find accounts linked to phone
  POST /search/username — find accounts by username across platforms
  POST /search/domain   — find corporate/domain social presence
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.sociallinks.io"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Maps our target_type → SL API endpoint + request body builder
def _build_request(target: str, target_type: str) -> tuple[str, dict]:
    if target_type == "email":
        return "/search/email", {"email": target}
    if target_type == "phone":
        return "/search/phone", {"phone": target}
    if target_type == "username":
        return "/search/username", {"username": target}
    if target_type == "domain":
        return "/search/domain", {"domain": target}
    if target_type == "person":
        parts = target.split()
        body: dict[str, Any] = {"name": target}
        if len(parts) >= 2:
            body["first_name"] = parts[0]
            body["last_name"] = " ".join(parts[1:])
        return "/search/person", body
    # fallback
    return "/search/person", {"name": target}


def _make_hit(profile: dict[str, Any], target: str) -> EvidenceHit:
    platform = profile.get("platform") or profile.get("network") or "unknown"
    username = profile.get("username") or profile.get("login") or ""
    display_name = profile.get("display_name") or profile.get("name") or username
    url = profile.get("url") or profile.get("profile_url") or None
    bio = (profile.get("bio") or profile.get("description") or "")[:200]
    followers = profile.get("followers") or profile.get("followers_count")
    location = profile.get("location") or ""
    verified = profile.get("verified", False)

    summary_parts = [f"Platform: {platform}"]
    if display_name:
        summary_parts.append(f"Name: {display_name}")
    if username:
        summary_parts.append(f"Username: {username}")
    if bio:
        summary_parts.append(f"Bio: {bio}")
    if followers is not None:
        summary_parts.append(f"Followers: {followers}")
    if location:
        summary_parts.append(f"Location: {location}")
    if verified:
        summary_parts.append("Verified: yes")

    return EvidenceHit(
        entity=username or display_name or target,
        entity_type="social_profile",
        title=f"{platform}: {display_name or username}",
        summary=" | ".join(summary_parts),
        confidence=0.75,
        source_url=url,
        timestamp=_utc_now(),
        raw=profile,
    )


class SocialLinksTool(BaseTool):
    info = ToolInfo(
        name="sociallinks",
        description=(
            "Searches Social Links API for social media profiles and digital footprints. "
            "Finds accounts across 500+ platforms by email, phone, username, person name, "
            "or domain. Returns profile URLs, bios, follower counts, and linked identities."
        ),
        supported_target_types=["email", "phone", "username", "person", "domain", "org"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    def _api_key(self) -> str | None:
        return getattr(self.settings, "sociallinks_api_key", None)

    async def run(
        self,
        target: str,
        target_type: str = "username",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        api_key = self._api_key()
        if not api_key:
            return ToolResult(
                source="sociallinks", query=target, success=False,
                errors=[
                    "OSINT_SOCIALLINKS_API_KEY not set. "
                    "Get access at https://sociallinks.io/products/sl-api"
                ],
            )

        endpoint, body = _build_request(target, target_type)
        body["limit"] = min(max_results, 20)

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.post(
                    f"{_BASE}{endpoint}",
                    json=body,
                    headers=headers,
                )
                if resp.status_code == 401:
                    return ToolResult(
                        source="sociallinks", query=target, success=False,
                        errors=["Social Links API 401 — check OSINT_SOCIALLINKS_API_KEY"],
                    )
                if resp.status_code == 402:
                    return ToolResult(
                        source="sociallinks", query=target, success=False,
                        errors=["Social Links API 402 — subscription required or quota exceeded"],
                    )
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="sociallinks", query=target, success=False,
                    errors=[f"Social Links API error {exc.response.status_code}: {exc.response.text[:200]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="sociallinks", query=target, success=False,
                    errors=[str(exc)],
                )

        # Response can be list or {"results": [...]}
        profiles: list[dict] = []
        if isinstance(data, list):
            profiles = data
        elif isinstance(data, dict):
            profiles = data.get("results") or data.get("profiles") or data.get("data") or []

        if not profiles:
            return ToolResult(
                source="sociallinks", query=target, success=True, hits=[],
                metadata={"endpoint": endpoint},
            )

        hits = [_make_hit(p, target) for p in profiles[:max_results]]
        return ToolResult(
            source="sociallinks",
            query=target,
            success=True,
            hits=hits,
            metadata={"endpoint": endpoint, "total": len(profiles)},
        )
