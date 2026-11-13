"""
Zehef — email OSINT tool that finds social/platform accounts and infostealer
(HudsonRock) data linked to an email address.

Checks ~15 platforms (Bandlab, Chess, Deezer, Duolingo, Flickr, GitHub,
Gravatar, Imgur, Instagram, PicsArt, Pinterest, Protonmail, Pornhub, Spotify,
Strava, Twitter) and queries the HudsonRock infostealer database.

Installed at C:\\Users\\OSINTLLM\\zehef (cloned from github.com/N0rz3/Zehef).
No API key required.
"""
from __future__ import annotations

import asyncio
import os
import re
import subprocess
from datetime import datetime, timezone
from typing import Any

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_ZEHEF_PYTHON = r"C:\Users\OSINTLLM\zehef-venv\Scripts\python.exe"
_ZEHEF_SCRIPT = r"C:\Users\OSINTLLM\zehef\zehef.py"
_ZEHEF_CWD    = r"C:\Users\OSINTLLM\zehef"
_TIMEOUT = 90

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[mK]|\x1b\[\d+;\d+;\d+m")
# Green ANSI prefix used by zehef for "not found / clean" results
_GREEN_PREFIX = "\x1b[38;2;0;201;87m"
# Red ANSI prefix used for "found / hit" results
_RED_PREFIX   = "\x1b[38;2;255;102;102m"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _parse_output(raw: str) -> dict:
    """Parse zehef output into structured sections."""
    result: dict = {
        "accounts_found": [],     # platforms where email IS registered (red > in zehef)
        "accounts_not_found": [], # platforms where email is NOT registered (green >)
        "hudsonrock": {},
        "paste_found": False,
        "generated_emails": [],
    }

    lines = raw.splitlines()
    section = None

    for line in lines:
        # Check raw line for section markers (some contain ANSI-wrapped keywords)
        stripped_clean = _strip_ansi(line).strip()

        # Detect sections — check raw line so ANSI-wrapped keywords are caught
        if "Leak search" in line:
            section = "leak"
            continue
        if "HudsonRock" in line and "result" in line:
            section = "hudsonrock"
            continue
        if "Account search" in line:
            section = "accounts"
            continue
        if "Email generation" in line:
            section = "emails"
            continue

        if section == "leak":
            if "No paste found" in stripped_clean:
                result["paste_found"] = False
            elif stripped_clean.startswith(">") and len(stripped_clean) > 2:
                result["paste_found"] = True

        elif section == "hudsonrock":
            # HudsonRock lines are plain (no ANSI): > Total user services : 23
            if stripped_clean.startswith(">"):
                kv = stripped_clean.lstrip("> ").strip()
                if ":" in kv:
                    k, v = kv.split(":", 1)
                    result["hudsonrock"][k.strip()] = v.strip()

        elif section == "accounts":
            if not stripped_clean.startswith(">"):
                continue
            platform = stripped_clean.lstrip("> ").strip()
            # Skip error/ratelimit/noise lines
            if not platform or "Error" in platform or "Ratelimit" in platform \
                    or "up to date" in platform or "generated" in platform.lower() \
                    or "@" in platform:
                continue
            # Determine found vs not found by ANSI color prefix in raw line
            if _RED_PREFIX in line:
                result["accounts_found"].append(platform)
            elif _GREEN_PREFIX in line:
                result["accounts_not_found"].append(platform)

        elif section == "emails":
            if "@" in stripped_clean and not stripped_clean.startswith(">"):
                result["generated_emails"].append(stripped_clean)

    return result


class ZehefTool(BaseTool):
    info = ToolInfo(
        name="zehef",
        description=(
            "Zehef email OSINT — checks ~15 platforms for account registration "
            "(Bandlab, Chess, Deezer, Duolingo, Flickr, GitHub, Gravatar, Imgur, "
            "Instagram, Pinterest, Protonmail, Spotify, Strava, Twitter) and queries "
            "the HudsonRock infostealer database for credential exposure. "
            "No API key required."
        ),
        supported_target_types=["email"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "email",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        if target_type != "email":
            return ToolResult(
                source="zehef", query=target, success=False,
                errors=["Zehef only supports email targets."],
            )

        # Run zehef synchronously in a thread pool to avoid Windows asyncio
        # ProactorEventLoop subprocess issues when many tools run concurrently.
        # Strip venv env vars so they don't shadow zehef's local 'lib' package.
        clean_env = {
            k: v for k, v in os.environ.items()
            if k not in ("PYTHONPATH", "VIRTUAL_ENV", "VIRTUAL_ENV_PROMPT")
        }

        def _run_sync() -> tuple[int, str]:
            try:
                result = subprocess.run(
                    [_ZEHEF_PYTHON, _ZEHEF_SCRIPT, target],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    cwd=_ZEHEF_CWD,
                    env=clean_env,
                    timeout=_TIMEOUT,
                )
                return result.returncode, result.stdout.decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                return -1, ""
            except Exception as exc:
                return -2, str(exc)

        loop = asyncio.get_running_loop()
        rc, output = await loop.run_in_executor(None, _run_sync)

        if rc == -1:
            return ToolResult(source="zehef", query=target, success=False,
                              errors=[f"Zehef timed out after {_TIMEOUT}s"])
        if rc == -2:
            return ToolResult(source="zehef", query=target, success=False,
                              errors=[output or "Zehef subprocess error"])

        parsed = _parse_output(output)

        hits: list[EvidenceHit] = []

        # HudsonRock infostealer hit — high value
        hr = parsed["hudsonrock"]
        if hr and hr.get("Total user services", "0") != "0":
            summary_parts = []
            for k, v in hr.items():
                if v and v != "0":
                    summary_parts.append(f"{k}: {v}")
            hits.append(EvidenceHit(
                entity=target,
                entity_type="credential_exposure",
                title=f"HudsonRock infostealer record — {hr.get('Date compromised', 'unknown date')}",
                summary=". ".join(summary_parts[:8]),
                confidence=0.85,
                source_url="https://www.hudsonrock.com/threat-intelligence-cybercrime-tools",
                timestamp=_utc_now(),
                raw=hr,
            ))

        # Registered accounts
        if parsed["accounts_found"]:
            platforms = ", ".join(parsed["accounts_found"])
            hits.append(EvidenceHit(
                entity=target,
                entity_type="email",
                title=f"Email registered on {len(parsed['accounts_found'])} platforms",
                summary=f"Zehef found {target} registered on: {platforms}",
                confidence=0.75,
                source_url=None,
                timestamp=_utc_now(),
                raw={"platforms": parsed["accounts_found"]},
            ))

        # Paste/leak hit
        if parsed["paste_found"]:
            hits.append(EvidenceHit(
                entity=target,
                entity_type="leak",
                title="Email found in paste/leak",
                summary=f"{target} appears in a paste or public leak.",
                confidence=0.70,
                source_url=None,
                timestamp=_utc_now(),
                raw={},
            ))

        if not hits:
            return ToolResult(
                source="zehef", query=target, success=True, hits=[],
                metadata={
                    "note": "No significant findings from Zehef.",
                    "accounts_checked": parsed["accounts_not_found"],
                    "generated_emails": parsed["generated_emails"],
                },
            )

        return ToolResult(
            source="zehef",
            query=target,
            success=True,
            hits=hits,
            metadata={
                "accounts_found": parsed["accounts_found"],
                "accounts_not_found": parsed["accounts_not_found"],
                "generated_emails": parsed["generated_emails"],
                "hudsonrock_hit": bool(hr),
            },
        )
