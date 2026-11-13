"""
Social Analyzer — multi-platform username/profile search across 1000+ sites.
Analyses social media presence and profile metadata.
Free, open-source. Install: pip install social-analyzer
https://github.com/qeeqbox/social-analyzer
"""
from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _find_social_analyzer() -> str | None:
    import site
    # Package installs as "social-analyzer" (hyphen) folder — run via __main__.py
    for sp in site.getsitepackages():
        main = Path(sp) / "social-analyzer" / "__main__.py"
        if main.exists():
            return str(main)

    # Try standalone CLI names
    for cmd in ("social-analyzer", "social_analyzer"):
        if shutil.which(cmd):
            return cmd
    return None


class SocialAnalyzerTool(BaseTool):
    info = ToolInfo(
        name="social_analyzer",
        description=(
            "Social Analyzer — searches usernames across 1000+ social platforms, "
            "analyses profile metadata (bio, follower count, link patterns). "
            "Open-source, no API key. Install: pip install social-analyzer"
        ),
        supported_target_types=["username", "person"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "username",
        max_results: int = 20,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        # Derive username
        if " " in target:
            username = target.replace(" ", "").lower()
        elif "@" in target:
            username = target.split("@")[0].lower()
        else:
            username = target

        mode = _find_social_analyzer()
        if not mode:
            result.success = False
            result.errors.append(
                "social-analyzer not installed. Run: pip install social-analyzer"
            )
            return result

        # mode is either a path to __main__.py or a CLI command name
        if mode.endswith(".py"):
            cmd = [sys.executable, mode]
        else:
            cmd = [mode]
        cmd += [
            "--username", username,
            "--output", "json",
            "--timeout", "8",
            "--top", str(min(max_results * 5, 100)),
        ]

        def _run_sync() -> subprocess.CompletedProcess:
            return subprocess.run(
                cmd,
                capture_output=True, text=True, timeout=120,
            )

        try:
            loop = asyncio.get_event_loop()
            proc = await loop.run_in_executor(None, _run_sync)
        except asyncio.TimeoutError:
            result.success = False
            result.errors.append("social-analyzer timed out after 120s")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"social-analyzer error: {exc}")
            return result

        # Parse JSON output — social-analyzer emits JSON lines or a JSON array
        profiles: list[dict] = []
        output = (proc.stdout or "") + (proc.stderr or "")
        for line in output.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                if obj.get("found") or obj.get("status") in ("found", "exists"):
                    profiles.append(obj)
            except json.JSONDecodeError:
                continue

        # Also try parsing as a JSON array
        if not profiles:
            try:
                parsed = json.loads(proc.stdout or "[]")
                if isinstance(parsed, list):
                    profiles = [p for p in parsed if p.get("found") or p.get("url")]
            except json.JSONDecodeError:
                pass

        if not profiles:
            result.metadata = {
                "note": f"No profiles found for '{username}' via Social Analyzer.",
                "username_checked": username,
                "stderr": proc.stderr[:300] if proc.stderr else "",
            }
            return result

        for p in profiles[:max_results]:
            site    = p.get("website") or p.get("name") or p.get("site", "")
            url     = p.get("url") or p.get("link") or p.get("uri", "")
            bio     = p.get("bio") or p.get("description") or ""
            follows = p.get("followers") or p.get("follower_count") or ""
            category = p.get("category") or ""

            parts = [f"Platform: {site}"] if site else []
            if url:
                parts.append(f"URL: {url}")
            if bio:
                parts.append(f"Bio: {bio[:100]}")
            if follows:
                parts.append(f"Followers: {follows}")
            if category:
                parts.append(f"Category: {category}")

            result.hits.append(EvidenceHit(
                entity=username,
                entity_type="social_profile",
                title=f"Social Analyzer: {site or url}",
                summary=" | ".join(parts) if parts else f"Profile found: {url}",
                confidence=0.75,
                source_url=url or "",
                timestamp=ts,
                raw=p,
            ))

        result.metadata = {
            "username_checked": username,
            "profiles_found":   len(profiles),
        }
        return result
