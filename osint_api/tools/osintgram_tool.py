"""
Osintgram-style Instagram OSINT via instagrapi.

Uses a **dedicated burner Instagram account** — never your real account.
Credentials are stored in .env as OSINT_INSTAGRAM_USERNAME and
OSINT_INSTAGRAM_PASSWORD. Session is cached to avoid repeated logins.

What it extracts (beyond what Toutatis gives):
  - Followers / following lists (up to max_results each)
  - Tagged locations / geotags from recent posts
  - Hashtags used by the target
  - Profile picture URL
  - Post metadata (captions, timestamps, like counts)
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

# Session file so we re-use the login across runs
_SESSION_PATH = Path("osint_api_data/instagrapi_session.json")
_SESSION_PATH.parent.mkdir(parents=True, exist_ok=True)

_client_cache: Any = None  # module-level cached client


def _get_client(username: str, password: str):
    """Return a logged-in instagrapi Client, reusing the cached session."""
    global _client_cache
    if _client_cache is not None:
        return _client_cache

    from instagrapi import Client

    cl = Client()
    cl.delay_range = [2, 5]  # polite pacing

    if _SESSION_PATH.exists():
        try:
            cl.load_settings(_SESSION_PATH)
            cl.login(username, password)
            _client_cache = cl
            return cl
        except Exception:
            _SESSION_PATH.unlink(missing_ok=True)

    cl.login(username, password)
    cl.dump_settings(_SESSION_PATH)
    _client_cache = cl
    return cl


class OsintgramTool(BaseTool):
    info = ToolInfo(
        name="osintgram",
        description=(
            "Deep Instagram OSINT via instagrapi — extracts followers, following, "
            "tagged locations, hashtags, and post metadata for a username. "
            "Requires OSINT_INSTAGRAM_USERNAME and OSINT_INSTAGRAM_PASSWORD "
            "(burner account only — never use your real account)."
        ),
        supported_target_types=["username", "person"],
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

        cfg = get_settings()
        ig_user = (cfg.instagram_username or "").strip()
        ig_pass = (cfg.instagram_password or "").strip()

        if not ig_user or not ig_pass:
            result.success = False
            result.errors.append(
                "OSINT_INSTAGRAM_USERNAME and OSINT_INSTAGRAM_PASSWORD not set. "
                "Add a dedicated burner Instagram account to .env — never use your real account."
            )
            return result

        username = target.strip().lstrip("@").split("@")[0]

        def _fetch():
            cl = _get_client(ig_user, ig_pass)

            user = cl.user_info_by_username(username)
            user_id = user.pk

            info = {
                "id": str(user_id),
                "username": user.username,
                "full_name": user.full_name,
                "biography": user.biography,
                "follower_count": user.follower_count,
                "following_count": user.following_count,
                "media_count": user.media_count,
                "is_private": user.is_private,
                "is_verified": user.is_verified,
                "is_business": user.is_business,
                "external_url": str(user.external_url or ""),
                "profile_pic_url": str(user.profile_pic_url or ""),
                "category": user.category or "",
            }

            followers, following, locations, hashtags, posts = [], [], [], [], []

            if not user.is_private:
                # Recent posts (up to max_results)
                try:
                    medias = cl.user_medias(user_id, amount=max_results)
                    for m in medias:
                        caption = (m.caption_text or "")[:200]
                        tags = [f"#{t}" for t in (m.usertags or [])]
                        post_hashtags = [w for w in caption.split() if w.startswith("#")]
                        hashtags.extend(post_hashtags)
                        if m.location:
                            loc = f"{m.location.name or ''} ({m.location.lat},{m.location.lng})"
                            locations.append(loc.strip("() "))
                        posts.append({
                            "url": f"https://www.instagram.com/p/{m.code}/",
                            "caption": caption,
                            "timestamp": m.taken_at.isoformat() if m.taken_at else "",
                            "like_count": m.like_count or 0,
                            "comment_count": m.comment_count or 0,
                        })
                except Exception:
                    pass

                # Followers sample
                try:
                    fwrs = cl.user_followers(user_id, amount=min(max_results, 50))
                    followers = [u.username for u in fwrs.values()]
                except Exception:
                    pass

                # Following sample
                try:
                    fwing = cl.user_following(user_id, amount=min(max_results, 50))
                    following = [u.username for u in fwing.values()]
                except Exception:
                    pass

            return info, followers, following, list(set(hashtags)), locations, posts

        try:
            loop = asyncio.get_event_loop()
            info, followers, following, hashtags, locations, posts = await loop.run_in_executor(None, _fetch)
        except Exception as exc:
            result.success = False
            result.errors.append(f"Osintgram error: {exc}")
            return result

        profile_url = f"https://www.instagram.com/{username}/"

        # Main profile hit
        summary_parts = [f"Instagram: @{username}."]
        if info["full_name"]:
            summary_parts.append(f"Name: {info['full_name']}.")
        summary_parts.append(
            f"Followers: {info['follower_count']:,} | Following: {info['following_count']:,} | Posts: {info['media_count']:,}."
        )
        if info["is_private"]:
            summary_parts.append("Private account.")
        if info["is_verified"]:
            summary_parts.append("Verified account.")
        if info["is_business"] and info["category"]:
            summary_parts.append(f"Business category: {info['category']}.")
        if info["biography"]:
            summary_parts.append(f"Bio: {info['biography'][:200]}")
        if info["external_url"]:
            summary_parts.append(f"URL: {info['external_url']}")

        result.hits.append(EvidenceHit(
            entity=username,
            entity_type="social_profile",
            title=f"Instagram: @{username}" + (f" ({info['full_name']})" if info["full_name"] else ""),
            summary=" ".join(summary_parts),
            confidence=0.95,
            source_url=profile_url,
        ))

        # Locations hit
        if locations:
            unique_locs = list(dict.fromkeys(locations))[:10]
            result.hits.append(EvidenceHit(
                entity=username,
                entity_type="location",
                title=f"Tagged locations for @{username}",
                summary=f"Locations found in recent posts: {'; '.join(unique_locs)}",
                confidence=0.85,
                source_url=profile_url,
            ))

        # Hashtags hit
        if hashtags:
            top_tags = list(dict.fromkeys(hashtags))[:20]
            result.hits.append(EvidenceHit(
                entity=username,
                entity_type="metadata",
                title=f"Hashtags used by @{username}",
                summary=f"Top hashtags: {' '.join(top_tags)}",
                confidence=0.8,
                source_url=profile_url,
            ))

        # Followers hit
        if followers:
            result.hits.append(EvidenceHit(
                entity=username,
                entity_type="social_graph",
                title=f"Followers of @{username} (sample)",
                summary=f"Sample followers: {', '.join(followers[:20])}",
                confidence=0.8,
                source_url=profile_url,
            ))

        # Following hit
        if following:
            result.hits.append(EvidenceHit(
                entity=username,
                entity_type="social_graph",
                title=f"@{username} follows (sample)",
                summary=f"Sample accounts followed: {', '.join(following[:20])}",
                confidence=0.8,
                source_url=profile_url,
            ))

        # Recent posts hits
        for post in posts[:5]:
            if post["caption"]:
                result.hits.append(EvidenceHit(
                    entity=username,
                    entity_type="post",
                    title=f"Instagram post by @{username}",
                    summary=(
                        f"Caption: {post['caption']} | "
                        f"Likes: {post['like_count']} | "
                        f"Date: {post['timestamp'][:10] if post['timestamp'] else 'unknown'}"
                    ),
                    confidence=0.9,
                    source_url=post["url"],
                ))

        result.metadata = {
            "instagram_id": info["id"],
            "follower_count": info["follower_count"],
            "following_count": info["following_count"],
            "media_count": info["media_count"],
            "is_private": info["is_private"],
            "is_verified": info["is_verified"],
            "is_business": info["is_business"],
            "profile_pic_url": info["profile_pic_url"],
            "locations_found": len(locations),
            "hashtags_found": len(hashtags),
        }

        return result
