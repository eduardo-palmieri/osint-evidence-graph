"""
Toutatis — Instagram account OSINT (email, phone, profile data).
Requires an Instagram session ID stored in OSINT_INSTAGRAM_SESSION_ID.

Get the session ID: log into Instagram in a browser, open DevTools →
Application → Cookies → instagram.com → copy the `sessionid` value.
"""
from __future__ import annotations

from typing import Any

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool


class ToutatisTool(BaseTool):
    info = ToolInfo(
        name="toutatis",
        description=(
            "Toutatis — extracts email, phone number and profile metadata from "
            "Instagram accounts by username. Requires OSINT_INSTAGRAM_SESSION_ID."
        ),
        supported_target_types=["username", "person", "query"],
        requires_api_key=True,
    )

    async def run(
        self,
        target: str,
        target_type: str = "username",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)

        session_id = (get_settings().instagram_session_id or "").strip()
        if not session_id:
            result.success = False
            result.errors.append(
                "OSINT_INSTAGRAM_SESSION_ID not set. "
                "Get it from your browser: DevTools → Application → Cookies → "
                "instagram.com → sessionid value."
            )
            return result

        # Derive Instagram username from input
        username = target.strip().lstrip("@")
        if "@" in username:
            username = username.split("@")[0]
        if " " in username:
            username = username.replace(" ", "").lower()

        try:
            import asyncio

            def _fetch():
                from toutatis.core import getInfo, advanced_lookup
                info = getInfo(username, session_id)
                lookup = advanced_lookup(username)
                return info, lookup

            loop = asyncio.get_event_loop()
            info_resp, lookup_resp = await loop.run_in_executor(None, _fetch)
        except Exception as exc:
            result.success = False
            result.errors.append(f"Toutatis error: {exc}")
            return result

        if info_resp.get("error"):
            result.success = False
            result.errors.append(f"Toutatis: {info_resp['error']}")
            return result

        data = info_resp.get("user") or {}
        if not data:
            result.success = False
            result.errors.append("Toutatis returned no user data.")
            return result

        # Extract fields from the returned dict
        ig_id      = data.get("userID", "") or data.get("pk", "")
        full_name  = data.get("full_name", "")
        bio        = data.get("biography", "")
        email      = data.get("public_email", "")
        phone_country = data.get("public_phone_country_code", "")
        phone_num  = data.get("public_phone_number", "")
        phone      = f"+{phone_country} {phone_num}".strip(" +") if phone_num else ""
        followers  = data.get("follower_count", 0)
        following  = data.get("following_count", 0)
        is_private = data.get("is_private", False)
        is_biz     = data.get("is_business", False)
        profile_url = f"https://www.instagram.com/{username}/"
        external_url = data.get("external_url", "")

        # Obfuscated email/phone from advanced_lookup
        lookup_data = lookup_resp.get("user") or {}
        obf_email = lookup_data.get("obfuscated_email", "")
        obf_phone = lookup_data.get("obfuscated_phone", "")

        # Main profile hit
        summary_parts = [f"Instagram profile for @{username}."]
        if full_name:
            summary_parts.append(f"Name: {full_name}.")
        if followers:
            summary_parts.append(f"Followers: {followers:,} | Following: {following:,}.")
        if is_biz:
            summary_parts.append("Business account.")
        if is_private:
            summary_parts.append("Account is private.")
        if bio:
            summary_parts.append(f"Bio: {bio[:200]}")
        if external_url:
            summary_parts.append(f"External URL: {external_url}")

        result.hits.append(EvidenceHit(
            entity=username,
            entity_type="social_profile",
            title=f"Instagram: @{username}" + (f" ({full_name})" if full_name else ""),
            summary=" ".join(summary_parts),
            confidence=0.9,
            source_url=profile_url,
        ))

        # Email hit
        if email:
            result.hits.append(EvidenceHit(
                entity=email,
                entity_type="email",
                title=f"Email from Instagram: {email}",
                summary=f"Public/business email found on @{username}'s Instagram profile.",
                confidence=0.9,
                source_url=profile_url,
            ))

        # Phone hit
        if phone:
            result.hits.append(EvidenceHit(
                entity=phone,
                entity_type="phone",
                title=f"Phone from Instagram: {phone}",
                summary=f"Public/business phone found on @{username}'s Instagram profile.",
                confidence=0.88,
                source_url=profile_url,
            ))

        # Obfuscated email from advanced_lookup
        if obf_email:
            result.hits.append(EvidenceHit(
                entity=obf_email,
                entity_type="email",
                title=f"Obfuscated email from Instagram: {obf_email}",
                summary=f"Partially redacted email linked to @{username} via Instagram account recovery.",
                confidence=0.75,
                source_url=profile_url,
            ))

        # Obfuscated phone from advanced_lookup
        if obf_phone:
            result.hits.append(EvidenceHit(
                entity=str(obf_phone),
                entity_type="phone",
                title=f"Obfuscated phone from Instagram: {obf_phone}",
                summary=f"Partially redacted phone linked to @{username} via Instagram account recovery.",
                confidence=0.75,
                source_url=profile_url,
            ))

        result.metadata = {
            "instagram_id": ig_id,
            "followers": followers,
            "following": following,
            "is_private": is_private,
            "is_business": is_biz,
            "has_email": bool(email),
            "has_phone": bool(phone),
            "has_obfuscated_email": bool(obf_email),
            "has_obfuscated_phone": bool(obf_phone),
        }

        if not result.hits:
            result.metadata["note"] = f"No profile data returned for @{username}."

        return result
