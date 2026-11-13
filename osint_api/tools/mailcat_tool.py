"""
Mailcat — finds email addresses associated with a username across ~25 mail providers
(Gmail, Yahoo, Outlook, Proton, Yandex, etc.) by probing account existence.
No API key required. Installed at C:\\Users\\OSINTLLM\\mailcat-venv.

For an email target, the username (local part) is extracted and searched.
For a username target, the username is searched directly.
"""
from __future__ import annotations

import asyncio
import re
import shutil
from datetime import datetime, timezone
from typing import Any

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import SubprocessTool

_MAILCAT = r"C:\Users\OSINTLLM\mailcat-venv\Scripts\mailcat.exe"
_TIMEOUT = 60  # seconds — mailcat probes ~25 providers in parallel

# Strip ANSI escape codes
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[mK]")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _parse_output(raw: str) -> list[str]:
    """Return list of confirmed live email addresses from mailcat output."""
    clean = _strip_ansi(raw)
    found: list[str] = []
    in_live = False

    for line in clean.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("live:"):
            in_live = True
            continue
        if in_live:
            # Lines under Live: look like:  *  user@provider.com
            if stripped.startswith("*"):
                email = stripped.lstrip("* ").strip()
                if "@" in email:
                    found.append(email)
            elif stripped and not stripped.startswith("["):
                # Non-bullet, non-log line after Live: section ends it
                in_live = False

    return found


class MailcatTool(SubprocessTool):
    info = ToolInfo(
        name="mailcat",
        description=(
            "Mailcat — checks if a username exists as an email address across ~25 "
            "mail providers (Gmail, Yahoo, Outlook, Proton, Yandex, Hotmail, etc.). "
            "For email targets, extracts the local part and searches all providers. "
            "No API key required."
        ),
        supported_target_types=["email", "username"],
        requires_api_key=False,
    )

    async def _run(
        self,
        target: str,
        target_type: str = "email",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        if not shutil.which(_MAILCAT) and not __import__("os").path.exists(_MAILCAT):
            return ToolResult(
                source="mailcat", query=target, success=False,
                errors=["mailcat not found at expected path. Install with: pip install git+https://github.com/sharsil/mailcat.git"],
            )

        # Extract username from email
        if target_type == "email" and "@" in target:
            username = target.split("@")[0]
        else:
            username = target

        cmd = [_MAILCAT, "-s", "--timeout", "15", username]

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=_TIMEOUT)
            except asyncio.TimeoutError:
                proc.kill()
                return ToolResult(
                    source="mailcat", query=target, success=False,
                    errors=[f"mailcat timed out after {_TIMEOUT}s"],
                )
            output = stdout.decode("utf-8", errors="replace")
        except Exception as exc:
            return ToolResult(
                source="mailcat", query=target, success=False,
                errors=[str(exc) or type(exc).__name__],
            )

        live_emails = _parse_output(output)

        if not live_emails:
            return ToolResult(
                source="mailcat", query=target, success=True, hits=[],
                metadata={
                    "username_searched": username,
                    "note": "No live mailboxes found for this username across checked providers.",
                },
            )

        hits: list[EvidenceHit] = []
        for email in live_emails[:max_results]:
            provider = email.split("@")[1] if "@" in email else "unknown"
            hits.append(EvidenceHit(
                entity=email,
                entity_type="email",
                title=f"Live mailbox: {email}",
                summary=f"Username '{username}' has an active mailbox at {provider}: {email}",
                confidence=0.80,
                source_url=None,
                timestamp=_utc_now(),
                raw={"email": email, "provider": provider, "username": username},
            ))

        return ToolResult(
            source="mailcat",
            query=target,
            success=True,
            hits=hits,
            metadata={
                "username_searched": username,
                "live_mailboxes_found": len(hits),
            },
        )
