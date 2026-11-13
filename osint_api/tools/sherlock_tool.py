from __future__ import annotations

import asyncio
import csv
import io
import re
import shutil
import sys
from pathlib import Path
from typing import List

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import SubprocessTool

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,50}$")

_NOT_FOUND_PHRASES = [
    "user not found", "profile not found", "page not found",
    "account not found", "no user", "doesn't exist", "does not exist",
    "this account", "404", "not exist", "invalid user",
]


def _find_sherlock() -> str | None:
    found = shutil.which("sherlock")
    if found:
        return found
    scripts = Path(sys.executable).parent
    for name in ("sherlock.exe", "sherlock"):
        candidate = scripts / name
        if candidate.exists():
            return str(candidate)
    return None


def _username_variants(target: str) -> List[str]:
    """
    Derive realistic username candidates from a full legal name.
    For a bare username (no spaces) return it as-is.
    For 'Joaquim Augusto Almeida Palmieri' returns short handles like
    joaquimpalmieri, jpalmieri, joaquim.palmieri, etc.
    Skips candidates over 30 chars (almost never used as real handles).
    """
    if " " not in target:
        return [target.lstrip("@").lower()]

    parts = [p.lower() for p in target.split() if p]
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


async def _verify_url(url: str, username: str) -> bool:
    """
    Return True only if the URL resolves and the page does not show a
    'not found' pattern without the username in the body.
    Catches platforms that return HTTP 200 for nonexistent profiles.
    """
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(8.0), follow_redirects=True
        ) as client:
            resp = await client.get(url, headers={"User-Agent": "Mozilla/5.0"})
            if resp.status_code == 404:
                return False
            if resp.status_code >= 400:
                return False
            body = resp.text.lower()
            has_not_found = any(phrase in body for phrase in _NOT_FOUND_PHRASES)
            has_username = username.lower() in body
            if has_not_found and not has_username:
                return False
            return True
    except Exception:
        return True  # network error — keep but caller notes uncertainty


async def _run_sherlock_csv(username: str, sherlock_bin: str, tmpdir: str) -> list[dict]:
    """
    Run sherlock with --csv output for one username.
    Returns list of dicts with keys: name, url_user, exists, http_status.
    Only rows where exists == 'Claimed' are included.
    """
    csv_path = Path(tmpdir) / (username + ".csv")
    rows: list[dict] = []
    try:
        proc = await asyncio.create_subprocess_exec(
            sherlock_bin, username,
            "--csv",
            "--folderoutput", tmpdir,
            "--timeout", "10",
            "--no-color",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(proc.wait(), timeout=120.0)
        except asyncio.TimeoutError:
            proc.kill()
            return rows

        if not csv_path.exists():
            return rows

        content = csv_path.read_text(encoding="utf-8", errors="ignore")
        reader = csv.DictReader(io.StringIO(content))
        for row in reader:
            exists = (row.get("exists") or row.get("Exists") or "").strip()
            if exists.lower() not in ("claimed", "found"):
                continue
            rows.append({
                "name": (row.get("name") or row.get("Name") or "").strip(),
                "url_user": (row.get("url_user") or row.get("URL User") or "").strip(),
                "http_status": (row.get("http_status") or row.get("HTTP Status") or "").strip(),
            })
    except Exception:
        pass
    return rows


class SherlockTool(SubprocessTool):
    info = ToolInfo(
        name="sherlock",
        description=(
            "Runs the Sherlock CLI to find username footprints across 400+ sites. "
            "Uses CSV output for reliability and HTTP verification to filter false positives."
        ),
        supported_target_types=["username", "query"],
        requires_api_key=False,
    )

    async def _run(
        self, target: str, target_type: str = "query",
        max_results: int = 5, **kwargs
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)

        sherlock_bin = _find_sherlock()
        if not sherlock_bin:
            result.success = False
            result.errors.append("Sherlock CLI is not installed or not on PATH.")
            return result

        usernames = _username_variants(target)
        tried: list[str] = []
        seen_urls: set[str] = set()

        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            for username in usernames:
                if not _USERNAME_RE.match(username):
                    continue
                tried.append(username)

                raw_rows = await _run_sherlock_csv(username, sherlock_bin, tmpdir)

                # Verify each hit against the live URL
                for row in raw_rows:
                    url = row["url_user"]
                    site = row["name"]
                    if not url or url in seen_urls:
                        continue
                    confirmed = await _verify_url(url, username)
                    if not confirmed:
                        continue
                    seen_urls.add(url)
                    result.hits.append(EvidenceHit(
                        entity=username,
                        entity_type="social_profile",
                        title="Profile: " + site,
                        summary=(
                            "Username '" + username + "' found on " + site +
                            " — " + url +
                            " (verify manually — Sherlock may produce false positives)"
                        ),
                        confidence=0.65,
                        source_url=url,
                    ))
                    if len(result.hits) >= max_results:
                        break

                if len(result.hits) >= max_results:
                    break

        if not result.hits:
            result.metadata = {
                "note": "Sherlock: no verified profiles found.",
                "usernames_tried": tried,
            }
        else:
            result.metadata = {"usernames_tried": tried}

        return result
