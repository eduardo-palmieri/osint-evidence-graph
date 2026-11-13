"""
Per-request settings override.

Merges user-supplied API keys (from the request body) with the server's
.env settings. User keys take precedence; server keys are the fallback.

Keys are NEVER stored server-side — they live only in the user's browser
and travel with each request. The server processes them and discards them.

Thread-safe: creates a shallow copy of the tool with overridden settings,
so concurrent requests never share mutable state.
"""
from __future__ import annotations

import copy
from typing import Any

from osint_api.config import Settings, get_settings
from osint_api.schemas import UserAPIKeys


def merge_settings(user_keys: UserAPIKeys | None) -> Settings:
    """
    Return a Settings instance with user-supplied keys overlaid on top of
    the server's .env settings. Returns the singleton if no overrides.
    """
    if user_keys is None:
        return get_settings()

    base = get_settings()
    overrides: dict[str, Any] = {}

    key_map = {
        "shodan":            "shodan_api_key",
        "virustotal":        "virustotal_api_key",
        "censys_api_id":     "censys_api_id",
        "censys_api_secret": "censys_api_secret",
        "newsapi":           "newsapi_key",
        "ipinfo":            "ipinfo_token",
        "github":            "github_token",
        "twitter_bearer":    "twitter_bearer_token",
        "twitter_api_key":   "twitter_api_key",
        "twitter_api_secret":"twitter_api_secret",
        "twitter_access_token":  "twitter_access_token",
        "twitter_access_secret": "twitter_access_secret",
        "hybrid_analysis":   "hybrid_analysis_api_key",
        "telegram_api_id":   "telegram_api_id",
        "telegram_api_hash": "telegram_api_hash",
        "intelx":            "intelx_api_key",
        "abuseipdb":         "abuseipdb_api_key",
        "hibp":              "hibp_api_key",
        "securitytrails":    "securitytrails_api_key",
    }

    for user_field, settings_field in key_map.items():
        value = getattr(user_keys, user_field, None)
        if value:
            overrides[settings_field] = value

    if not overrides:
        return base

    return base.model_copy(update=overrides)


def clone_tool_with_settings(tool: Any, settings: Settings) -> Any:
    """
    Return a shallow copy of a tool instance with its settings replaced.
    Safe for per-request use — does not mutate the shared singleton tool.
    """
    cloned = copy.copy(tool)
    cloned.settings = settings
    return cloned
