"""
Twitter / X v2 API tool.

Uses App-Only bearer token auth (no user context needed for search).
The bearer token stored in .env may be URL-encoded — this tool decodes it.

Endpoints used:
  GET /2/tweets/search/recent       — recent tweet search (7-day window)
  GET /2/users/by/username/{user}   — user profile lookup
  GET /2/users/{id}/tweets          — user timeline

Free tier (Basic): 500k tweet reads/month, 100 req/15min on search
Docs: https://developer.twitter.com/en/docs/twitter-api
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.twitter.com/2"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)

_TWEET_FIELDS = "created_at,author_id,public_metrics,entities,lang"
_USER_FIELDS = "created_at,description,public_metrics,location,entities"
_EXPANSIONS = "author_id"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _bearer_header(token: str) -> dict[str, str]:
    # URL-decode in case token was stored percent-encoded
    decoded = unquote(token)
    return {"Authorization": f"Bearer {decoded}"}


class TwitterTool(BaseTool):
    info = ToolInfo(
        name="twitter",
        description=(
            "Searches Twitter/X for recent tweets and user profiles. "
            "Useful for person OSINT, event monitoring, threat actor tracking, "
            "and username resolution."
        ),
        supported_target_types=["query", "username", "person", "org", "domain"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    def _missing_key(self, target: str) -> ToolResult:
        return ToolResult(
            source="twitter", query=target, success=False,
            errors=["OSINT_TWITTER_BEARER_TOKEN not set."],
        )

    async def _search_tweets(
        self,
        client: httpx.AsyncClient,
        query: str,
        token: str,
        max_results: int,
    ) -> list[dict[str, Any]]:
        params = {
            "query": query,
            "max_results": min(max(max_results, 10), 100),
            "tweet.fields": _TWEET_FIELDS,
            "expansions": _EXPANSIONS,
            "user.fields": _USER_FIELDS,
        }
        resp = await client.get(
            f"{_BASE}/tweets/search/recent",
            headers=_bearer_header(token),
            params=params,
        )
        resp.raise_for_status()
        data = resp.json()
        return data.get("data", [])

    async def _lookup_user(
        self,
        client: httpx.AsyncClient,
        username: str,
        token: str,
    ) -> dict[str, Any] | None:
        params = {"user.fields": _USER_FIELDS}
        resp = await client.get(
            f"{_BASE}/users/by/username/{username}",
            headers=_bearer_header(token),
            params=params,
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json().get("data")

    def _tweet_hit(self, tweet: dict[str, Any], query: str) -> EvidenceHit:
        text = tweet.get("text", "")
        tweet_id = tweet.get("id", "")
        author_id = tweet.get("author_id", "")
        created = (tweet.get("created_at") or _utc_now())[:19].replace("T", " ")
        metrics = tweet.get("public_metrics", {})
        likes = metrics.get("like_count", 0)
        retweets = metrics.get("retweet_count", 0)
        lang = tweet.get("lang", "")

        summary = (
            f"Tweet: {text[:280]}. "
            f"Posted: {created} UTC. "
            f"Likes: {likes}, Retweets: {retweets}."
            + (f" Language: {lang}." if lang else "")
        )
        return EvidenceHit(
            entity=query, entity_type="tweet",
            title=text[:80],
            summary=summary,
            confidence=0.65,
            source_url=f"https://twitter.com/i/web/status/{tweet_id}",
            timestamp=tweet.get("created_at", _utc_now()),
            raw=tweet,
        )

    def _user_hit(self, user: dict[str, Any]) -> EvidenceHit:
        username = user.get("username", "")
        name = user.get("name", "")
        bio = (user.get("description") or "")[:200]
        location = user.get("location", "")
        metrics = user.get("public_metrics", {})
        followers = metrics.get("followers_count", 0)
        following = metrics.get("following_count", 0)
        tweets = metrics.get("tweet_count", 0)
        created = (user.get("created_at") or "")[:10]
        uid = user.get("id", "")

        summary = (
            f"Twitter user @{username} ({name}). "
            f"Followers: {followers:,}, Following: {following:,}, Tweets: {tweets:,}. "
            + (f"Location: {location}. " if location else "")
            + (f"Bio: {bio}. " if bio else "")
            + (f"Account created: {created}." if created else "")
        )
        return EvidenceHit(
            entity=username, entity_type="twitter_user",
            title=f"@{username}",
            summary=summary.strip(),
            confidence=0.85,
            source_url=f"https://twitter.com/{username}",
            timestamp=user.get("created_at", _utc_now()),
            raw=user,
        )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        token = self.settings.twitter_bearer_token
        if not token:
            return self._missing_key(target)

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                # Username → profile lookup + recent tweets
                if target_type == "username":
                    user = await self._lookup_user(client, target.lstrip("@"), token)
                    hits: list[EvidenceHit] = []
                    if user:
                        hits.append(self._user_hit(user))
                    return ToolResult(
                        source="twitter", query=target, success=True, hits=hits,
                        metadata={"lookup_type": "user_profile"},
                    )

                # All other types → tweet search
                q = target
                if target_type == "domain":
                    q = f'"{target}"'
                elif target_type in {"person", "org"}:
                    q = f'"{target}" -is:retweet'

                tweets = await self._search_tweets(client, q, token, max_results)
                hits = [self._tweet_hit(t, target) for t in tweets[:max_results]]
                return ToolResult(
                    source="twitter", query=target, success=True, hits=hits,
                    metadata={"lookup_type": "tweet_search", "query": q},
                )

            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="twitter", query=target, success=False,
                    errors=[f"Twitter API error: {exc.response.status_code} {exc.response.text[:300]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="twitter", query=target, success=False,
                    errors=[str(exc)],
                )
