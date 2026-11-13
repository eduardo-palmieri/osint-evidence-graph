from __future__ import annotations

import asyncio
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, List

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import SubprocessTool

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,50}$")


def _find_maigret() -> str | None:
    found = shutil.which("maigret")
    if found:
        return found
    scripts = Path(sys.executable).parent
    for name in ("maigret.exe", "maigret"):
        candidate = scripts / name
        if candidate.exists():
            return str(candidate)
    return None


def _username_variants(target: str) -> List[str]:
    """Derive realistic username candidates from a full name or email."""
    if "@" in target:
        target = target.split("@")[0]
    if " " not in target:
        return [target.lstrip("@").lower()]
    parts = [p.lower() for p in target.split() if p]
    if not parts:
        return [target.lower()]
    first = parts[0]
    last = parts[-1]
    middle = parts[1:-1]
    candidates_raw = [
        first + last,
        first[0] + last,
        first + "." + last,
        first[0] + "." + last,
        first + "_" + last,
    ]
    if middle:
        candidates_raw.append(first + middle[-1] + last)
        candidates_raw.append(first + middle[0])
    seen: set[str] = set()
    out: List[str] = []
    for c in candidates_raw:
        c = re.sub(r"[^A-Za-z0-9_.\-]", "", c)
        if c and c not in seen and len(c) <= 30 and _USERNAME_RE.match(c):
            seen.add(c)
            out.append(c)
    return out or [first + last]


class MaigretTool(SubprocessTool):
    info = ToolInfo(
        name="maigret",
        description=(
            "Runs Maigret for username OSINT across 3000+ sites with fewer false positives "
            "than Sherlock. Install with: pip install maigret"
        ),
        supported_target_types=["username", "person", "email", "query"],
        requires_api_key=False,
    )

    async def _run(
        self, target: str, target_type: str = "username",
        max_results: int = 10, **kwargs: Any
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)

        maigret_bin = _find_maigret()
        if not maigret_bin:
            result.success = False
            result.errors.append("Maigret not installed. Run: pip install maigret")
            return result

        import subprocess

        usernames = _username_variants(target)
        tried: list[str] = []
        seen_urls: set[str] = set()

        for username in usernames:
            if not _USERNAME_RE.match(username):
                continue
            tried.append(username)

            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    def _run_sync(uname=username, td=tmpdir):
                        return subprocess.run(
                            [maigret_bin, uname,
                             "--no-extracting",
                             "--folderoutput", td,
                             "--timeout", "10",
                             "--retries", "1",
                             "--top-sites", str(min(max_results * 20, 500))],
                            capture_output=True, text=True, timeout=120,
                        )

                    loop = asyncio.get_event_loop()
                    await loop.run_in_executor(None, _run_sync)

                    json_out = Path(tmpdir) / (username + ".json")
                    if not json_out.exists():
                        continue

                    data = json.loads(json_out.read_text(encoding="utf-8"))

            except Exception as exc:
                result.errors.append("Maigret error for '" + username + "': " + str(exc))
                continue

            # Maigret JSON: {"sites": {"SiteName": {"status": {"id": "CLAIMED"}, "url": "..."}}}
            sites = data.get("sites", {}) if isinstance(data, dict) else {}
            for site_name, site_data in sites.items():
                if len(result.hits) >= max_results:
                    break
                status = site_data.get("status", {})
                status_id = status.get("id", "") if isinstance(status, dict) else str(status)
                if status_id not in ("CLAIMED", "FOUND"):
                    continue
                url = site_data.get("url") or site_data.get("url_user") or ""
                if url and url in seen_urls:
                    continue
                if url:
                    seen_urls.add(url)
                result.hits.append(EvidenceHit(
                    entity=username,
                    entity_type="social_profile",
                    title="Profile: " + site_name,
                    summary=(
                        "Username '" + username + "' confirmed on " + site_name +
                        (" — " + url if url else "")
                    ),
                    confidence=0.82,
                    source_url=url or None,
                ))

            if len(result.hits) >= max_results:
                break

        if not result.hits:
            result.metadata = {
                "note": "Maigret found no confirmed profiles.",
                "usernames_tried": tried,
            }
        else:
            result.metadata = {"usernames_tried": tried}

        return result
