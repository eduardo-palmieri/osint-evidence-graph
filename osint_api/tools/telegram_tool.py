"""
Telegram tool — search public channels and groups via Telethon MTProto client.

IMPORTANT — First-run authentication required:
  Telethon connects via your API credentials (api_id + api_hash), but requires
  a one-time phone-number verification to create a session file. Run the
  setup script before using the API:

    python -m osint_api.tools.telegram_setup

  This creates 'telegram_session.session' in the project root. The session
  persists across restarts. Keep it secret (it's equivalent to being logged in).

Requires: telethon>=1.28 (pip install telethon)

Capabilities:
  - Search messages in public channels/groups by keyword
  - Resolve channel usernames to metadata (title, description, subscriber count)
  - Get recent messages from a known public channel

Limitations:
  - Only public channels — no private groups without membership
  - Search index is limited on Telegram side (~few thousand results max)
  - Rate limits apply (Telethon handles FloodWait automatically)
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

logger = logging.getLogger(__name__)
_SESSION_FILE = "telegram_session"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check_telethon() -> bool:
    try:
        import telethon  # noqa: F401
        return True
    except ImportError:
        return False


class TelegramTool(BaseTool):
    info = ToolInfo(
        name="telegram",
        description=(
            "Searches public Telegram channels and groups for threat intelligence. "
            "Requires one-time phone-number authentication (run telegram_setup). "
            "Needs: pip install telethon"
        ),
        supported_target_types=["query", "username", "org", "person"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        api_id = self.settings.telegram_api_id
        api_hash = self.settings.telegram_api_hash

        if not api_id or not api_hash:
            return ToolResult(
                source="telegram", query=target, success=False,
                errors=[
                    "OSINT_TELEGRAM_API_ID and OSINT_TELEGRAM_API_HASH not set. "
                    "Register at https://my.telegram.org/apps"
                ],
            )

        if not _check_telethon():
            return ToolResult(
                source="telegram", query=target, success=False,
                errors=["Telethon not installed. Run: pip install telethon"],
            )

        try:
            from telethon import TelegramClient
            from telethon.errors import FloodWaitError, SessionPasswordNeededError
            from telethon.tl.types import Channel, Chat
        except ImportError as exc:
            return ToolResult(
                source="telegram", query=target, success=False,
                errors=[str(exc)],
            )

        hits: list[EvidenceHit] = []

        try:
            async with TelegramClient(_SESSION_FILE, int(api_id), api_hash) as client:
                if not await client.is_user_authorized():
                    return ToolResult(
                        source="telegram", query=target, success=False,
                        errors=[
                            "Telegram session not authenticated. "
                            "Run: python -m osint_api.tools.telegram_setup"
                        ],
                    )

                if target_type == "username":
                    # Resolve channel/user by username
                    entity = await client.get_entity(target.lstrip("@"))
                    title = getattr(entity, "title", "") or getattr(entity, "username", "")
                    username = getattr(entity, "username", "")
                    about = getattr(entity, "about", "") or ""
                    participants = getattr(entity, "participants_count", None)

                    summary = (
                        f"Telegram entity: {title} (@{username}). "
                        + (f"Subscribers: {participants:,}. " if participants else "")
                        + (f"Description: {about[:200]}." if about else "")
                    )
                    hits.append(EvidenceHit(
                        entity=username or target,
                        entity_type="telegram_channel",
                        title=title,
                        summary=summary.strip(),
                        confidence=0.85,
                        source_url=f"https://t.me/{username}" if username else None,
                        timestamp=_utc_now(),
                        raw={"title": title, "username": username, "participants": participants},
                    ))

                else:
                    # Search messages across dialogs
                    from telethon.tl.functions.messages import SearchGlobalRequest
                    from telethon.tl.types import InputMessagesFilterEmpty

                    result = await client(SearchGlobalRequest(
                        q=target,
                        filter=InputMessagesFilterEmpty(),
                        min_date=None,
                        max_date=None,
                        offset_rate=0,
                        offset_peer=await client.get_input_entity("me"),
                        offset_id=0,
                        limit=min(max_results, 20),
                    ))

                    for msg in result.messages[:max_results]:
                        text = getattr(msg, "message", "") or ""
                        date = getattr(msg, "date", None)
                        date_str = date.isoformat() if date else _utc_now()
                        peer_id = getattr(msg, "peer_id", None)
                        chat_id = getattr(peer_id, "channel_id", None) or getattr(peer_id, "chat_id", "?")

                        summary = f"Telegram message: {text[:300]}. Date: {date_str[:10]}."
                        hits.append(EvidenceHit(
                            entity=target,
                            entity_type="telegram_message",
                            title=text[:80],
                            summary=summary,
                            confidence=0.60,
                            source_url=None,
                            timestamp=date_str,
                            raw={"chat_id": chat_id, "text": text, "date": date_str},
                        ))

        except Exception as exc:
            return ToolResult(
                source="telegram", query=target, success=False,
                errors=[f"Telegram error: {exc}"],
            )

        return ToolResult(
            source="telegram",
            query=target,
            success=True,
            hits=hits,
            metadata={"lookup_type": "username" if target_type == "username" else "message_search"},
        )


if __name__ == "__main__":
    # telegram_setup — run once interactively to create the session file
    import asyncio

    async def setup() -> None:
        settings = get_settings()
        if not settings.telegram_api_id or not settings.telegram_api_hash:
            print("ERROR: Set OSINT_TELEGRAM_API_ID and OSINT_TELEGRAM_API_HASH in .env first.")
            return
        if not _check_telethon():
            print("ERROR: Run: pip install telethon")
            return
        from telethon import TelegramClient
        async with TelegramClient(_SESSION_FILE, int(settings.telegram_api_id), settings.telegram_api_hash) as client:
            await client.start()
            me = await client.get_me()
            print(f"Authenticated as: {me.first_name} (@{me.username})")
            print(f"Session saved to: {_SESSION_FILE}.session")

    asyncio.run(setup())
