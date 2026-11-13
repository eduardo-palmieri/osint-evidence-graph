"""
Settings routes — exposes key schema so the UI can build its settings form
dynamically. No keys are ever stored server-side.
"""
from __future__ import annotations

from fastapi import APIRouter

router = APIRouter(prefix="/settings", tags=["settings"])

_KEY_SCHEMA = [
    {"field": "shodan",             "label": "Shodan API Key",            "link": "https://account.shodan.io/",                      "free": True,  "group": "Network"},
    {"field": "censys_api_id",      "label": "Censys API ID",             "link": "https://search.censys.io/account/api",            "free": True,  "group": "Network"},
    {"field": "censys_api_secret",  "label": "Censys API Secret",         "link": "https://search.censys.io/account/api",            "free": True,  "group": "Network"},
    {"field": "ipinfo",             "label": "IPInfo Token",              "link": "https://ipinfo.io/account/token",                  "free": True,  "group": "Network"},
    {"field": "abuseipdb",          "label": "AbuseIPDB API Key",         "link": "https://www.abuseipdb.com/api",                   "free": True,  "group": "Network"},
    {"field": "virustotal",         "label": "VirusTotal API Key",        "link": "https://www.virustotal.com/gui/my-apikey",         "free": True,  "group": "Threat Intel"},
    {"field": "hybrid_analysis",    "label": "Hybrid Analysis API Key",   "link": "https://www.hybrid-analysis.com/my-account?tab=api-key", "free": True, "group": "Threat Intel"},
    {"field": "newsapi",            "label": "NewsAPI Key",               "link": "https://newsapi.org/register",                    "free": True,  "group": "OSINT"},
    {"field": "github",             "label": "GitHub Token",              "link": "https://github.com/settings/tokens",              "free": True,  "group": "OSINT"},
    {"field": "twitter_bearer",     "label": "Twitter Bearer Token",      "link": "https://developer.twitter.com/en/portal/dashboard","free": False, "group": "Social"},
    {"field": "intelx",             "label": "Intelligence X API Key",    "link": "https://intelx.io/account?tab=developer",         "free": True,  "group": "OSINT"},
    {"field": "securitytrails",     "label": "SecurityTrails API Key",    "link": "https://securitytrails.com/",                     "free": True,  "group": "DNS"},
    {"field": "hibp",               "label": "Have I Been Pwned Key",     "link": "https://haveibeenpwned.com/API/Key",              "free": False, "group": "Identity"},
    {"field": "telegram_api_id",    "label": "Telegram API ID",           "link": "https://my.telegram.org/apps",                   "free": True,  "group": "Social"},
    {"field": "telegram_api_hash",  "label": "Telegram API Hash",         "link": "https://my.telegram.org/apps",                   "free": True,  "group": "Social"},
]


@router.get(
    "/keys/schema",
    summary="List all configurable API keys",
    description="Returns metadata for every key the UI should display in the Settings page.",
    tags=["settings"],
)
async def keys_schema():
    return {"keys": _KEY_SCHEMA}
