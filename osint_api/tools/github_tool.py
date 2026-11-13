"""
GitHub tool — search repos, code, users, and commits for OSINT signals.

Uses GitHub REST API v3 search endpoints.
Endpoint: https://api.github.com/search/{resource}?q={query}
Auth: Authorization: Bearer {token}
Rate limit: 30 search req/min authenticated (vs 10/min unauthenticated)
Docs: https://docs.github.com/en/rest/search
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.github.com"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)

_SEARCH_TYPES = {
    "repo": "repositories",
    "code": "code",
    "user": "users",
    "commit": "commits",
    "issue": "issues",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


class GitHubTool(BaseTool):
    info = ToolInfo(
        name="github",
        description=(
            "Searches GitHub for repositories, code, users, commits, and issues. "
            "Useful for threat actor infrastructure, credential leaks, malware source code, "
            "and username/alias resolution."
        ),
        supported_target_types=["query", "username", "domain", "email", "org"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    def _build_query(self, target: str, target_type: str) -> tuple[str, str]:
        """Return (query_string, search_type)."""
        if target_type == "username":
            return target, "user"
        if target_type == "email":
            return f'"{target}" in:email type:user', "user"
        if target_type == "org":
            return f"org:{target}", "repo"
        if target_type == "domain":
            return f'"{target}"', "code"
        return target, "repo"

    async def _search(
        self,
        client: httpx.AsyncClient,
        search_type: str,
        query: str,
        token: str,
        max_results: int,
    ) -> list[dict[str, Any]]:
        endpoint = _SEARCH_TYPES.get(search_type, "repositories")
        url = f"{_BASE}/search/{endpoint}"
        params = {"q": query, "per_page": min(max_results, 30), "sort": "updated"}

        resp = await client.get(url, headers=_headers(token), params=params)
        resp.raise_for_status()
        return resp.json().get("items", [])

    def _repo_hit(self, item: dict[str, Any]) -> EvidenceHit:
        name = item.get("full_name", "")
        desc = item.get("description", "") or ""
        stars = item.get("stargazers_count", 0)
        lang = item.get("language", "") or ""
        updated = item.get("updated_at", _utc_now())[:10]
        url = item.get("html_url", "")
        topics = item.get("topics", [])

        summary = (
            f"GitHub repo: {name}. Stars: {stars}. "
            f"Language: {lang}. Updated: {updated}. "
            + (f"Description: {desc[:200]}. " if desc else "")
            + (f"Topics: {', '.join(topics[:5])}." if topics else "")
        )
        return EvidenceHit(
            entity=name, entity_type="github_repo",
            title=name, summary=summary.strip(), confidence=0.75,
            source_url=url, timestamp=updated, raw=item,
        )

    def _code_hit(self, item: dict[str, Any]) -> EvidenceHit:
        path = item.get("path", "")
        repo = item.get("repository", {}).get("full_name", "")
        url = item.get("html_url", "")
        summary = f"Code match in {repo}: {path}."
        return EvidenceHit(
            entity=f"{repo}/{path}", entity_type="github_code",
            title=path, summary=summary, confidence=0.70,
            source_url=url, timestamp=_utc_now(), raw=item,
        )

    def _user_hit(self, item: dict[str, Any]) -> EvidenceHit:
        login = item.get("login", "")
        user_type = item.get("type", "User")
        url = item.get("html_url", "")
        summary = f"GitHub {user_type}: {login}."
        return EvidenceHit(
            entity=login, entity_type="github_user",
            title=login, summary=summary, confidence=0.80,
            source_url=url, timestamp=_utc_now(), raw=item,
        )

    def _commit_hit(self, item: dict[str, Any]) -> EvidenceHit:
        commit = item.get("commit", {})
        message = (commit.get("message") or "")[:120]
        author = commit.get("author", {}).get("name", "")
        url = item.get("html_url", "")
        repo = item.get("repository", {}).get("full_name", "")
        date = commit.get("author", {}).get("date", _utc_now())[:10]
        summary = f"Commit by {author} in {repo}: {message}. Date: {date}."
        return EvidenceHit(
            entity=repo, entity_type="github_commit",
            title=message[:80], summary=summary, confidence=0.70,
            source_url=url, timestamp=date, raw=item,
        )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        token = self.settings.github_token
        if not token:
            return ToolResult(
                source="github", query=target, success=False,
                errors=["OSINT_GITHUB_TOKEN not set. Create at https://github.com/settings/tokens"],
            )

        # Allow caller to override search type via params
        search_type = kwargs.get("search_type") or None
        query, auto_type = self._build_query(target, target_type)
        search_type = search_type or auto_type

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                items = await self._search(client, search_type, query, token, max_results)
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="github", query=target, success=False,
                    errors=[f"GitHub API error: {exc.response.status_code} {exc.response.text[:300]}"],
                )
            except Exception as exc:
                return ToolResult(
                    source="github", query=target, success=False,
                    errors=[str(exc)],
                )

        _hit_builders = {
            "user": self._user_hit,
            "code": self._code_hit,
            "commit": self._commit_hit,
        }
        builder = _hit_builders.get(search_type, self._repo_hit)
        hits = [builder(item) for item in items[:max_results]]

        return ToolResult(
            source="github", query=target, success=True, hits=hits,
            metadata={"search_type": search_type, "query": query},
        )
