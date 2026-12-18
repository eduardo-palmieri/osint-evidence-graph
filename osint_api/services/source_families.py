"""
Canonical tool → source-family mapping for the Evidence State Graph.

A "family" is a group of tools that draw from substantially the same
underlying data, so a claim supported by two tools in the same family
does NOT satisfy the ≥2-independent-families rule from the paper.

Rule (paper §3.3):
  SUPPORTED   iff  |{family(s) : s supports claim, no ancestor also supports}| ≥ 2
                   AND no source contradicts
  CONTRADICTED iff any source contradicts
  UNRESOLVED  iff ≥1 supporting source but <2 families
  UNSUPPORTED iff no supporting sources

Unknown tool names fall through to family "other" and trigger a WARNING.
"""
from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Canonical family map
# ---------------------------------------------------------------------------
# Keys are the exact tool names used in ToolResult.source / ToolInfo.name.
# Update this dict when adding new tools — do NOT duplicate the mapping in
# adaptive_controller.py or source_manipulation.py.

TOOL_FAMILIES: dict[str, str] = {
    # ── wiki ────────────────────────────────────────────────────────────────
    "wikipedia":              "wiki",
    "wikidata":               "wiki",
    # ── news ────────────────────────────────────────────────────────────────
    "news":                   "news",
    "gdelt":                  "news",
    "gnews":                  "news",
    "thenewsapi":             "news",
    "worldnews":              "news",
    "eventregistry":          "news",
    "currents":               "news",
    # ── scan (internet-wide scanning + threat-intel from scanning) ──────────
    "shodan":                 "scan",
    "shodan_internetdb":      "scan",
    "shodan_exploits":        "scan",
    "censys":                 "scan",
    "virustotal":             "scan",
    "greynoise":              "scan",
    "urlscan":                "scan",
    "threatfox":              "scan",
    "urlhaus":                "scan",
    "alienvault":             "scan",
    "hackertarget_hostsearch": "scan",
    "hybrid_analysis":        "scan",
    "vt_subdomains":          "scan",    # VirusTotal subdomain enumeration
    "photon":                 "infra",   # Photon web crawler (infrastructure)
    # ── infra (DNS / BGP / WHOIS / registration records) ───────────────────
    "whois":                  "infra",
    "dns_lookup":             "infra",
    "dns_reverse":            "infra",
    "dns_email_security":     "infra",
    "bgp_ip":                 "infra",
    "ipinfo":                 "infra",
    "abuseipdb":              "infra",   # abuse-history lookup, infra-adjacent
    "crt_sh":                 "infra",
    "dnsdumpster":            "infra",
    "wayback_urls":           "infra",
    "m365_tenant":            "infra",
    "amass":                  "infra",
    "ipqualityscore":         "infra",
    # ── breach (credential/breach databases) ───────────────────────────────
    "hibp":                   "breach",
    "intelx":                 "breach",
    "breachdirectory":        "breach",
    "leaklookup":             "breach",
    "hudsonrock":             "breach",
    # ── data_broker (commercial people-data aggregators) ───────────────────
    "peopledatalabs":         "data_broker",
    "fullcontact":            "data_broker",
    "apollo":                 "data_broker",
    "skiptracing":            "data_broker",
    # ── sanctions ──────────────────────────────────────────────────────────
    "opensanctions":          "sanctions",
    "ofac_sanctions":         "sanctions",
    # ── corporate ──────────────────────────────────────────────────────────
    "opencorporates":         "corporate",
    # ── websearch (SERP engines) ────────────────────────────────────────────
    "search":                 "websearch",
    "serper":                 "websearch",
    "serpapi":                "websearch",
    "brightdata":             "websearch",
    "ahmia":                  "websearch",
    # ── username / email enumeration ────────────────────────────────────────
    "sherlock":               "username",
    "maigret":                "username",
    "whatsmyname":            "username",
    "social_analyzer":        "username",
    "zehef":                  "username",
    "mailcat":                "username",
    "holehe":                 "username",
    "email_permutation":      "username",
    # ── social (direct platform APIs) ──────────────────────────────────────
    "twitter":                "social",
    "github":                 "social",
    "linkedin":               "social",
    "instagram_scraper":      "social",
    "facebook":               "social",
    "tiktok":                 "social",
    "tiktok_scraper":         "social",
    "youtube":                "social",
    # ── email (email-specific lookups, distinct from username enum) ─────────
    "hunter":                 "email",
    "emailrep":               "email",
    # ── framework (OSINT frameworks that internally aggregate other tools) ──
    "spiderfoot":             "framework",
    "reconng":                "framework",
    "theharvester":           "framework",
}

# ---------------------------------------------------------------------------
# Seed tools per target type (paper §4.2 — 3–5 tools, ≥3 distinct families)
# ---------------------------------------------------------------------------
SEED_TOOLS: dict[str, list[str]] = {
    "person":   ["wikipedia", "wikidata", "news", "opensanctions", "search"],
    "org":      ["wikipedia", "opencorporates", "opensanctions", "news", "search"],
    "domain":   ["whois", "dns_lookup", "crt_sh", "virustotal", "search"],
    "ip":       ["whois", "shodan", "ipinfo", "virustotal", "search"],
    "email":    ["hibp", "intelx", "holehe", "emailrep", "search"],
    "username": ["sherlock", "github", "twitter", "search", "maigret"],
    "phone":    ["ipinfo", "peopledatalabs", "search"],
    "query":    ["search", "news", "wikipedia", "opensanctions"],
    "cve":      ["search", "news", "virustotal", "alienvault"],
}

_FALLBACK_FAMILY = "other"


def get_family(tool_name: str) -> str:
    """Return the canonical family for *tool_name*.

    Unknown tools return ``"other"`` and log a WARNING so they can be added
    to TOOL_FAMILIES before the next paper run.
    """
    family = TOOL_FAMILIES.get(tool_name)
    if family is None:
        logger.warning("source_families: unknown tool %r — assigning family 'other'", tool_name)
        return _FALLBACK_FAMILY
    return family


# Six-family scheme of the paper (Section 3.1): wiki, news, scan, breach,
# data_broker, other. Every family of the fine map that is not one of the first
# five (infra, websearch, sanctions, corporate, username, social, email,
# framework) belongs to "other".
PAPER_FAMILIES: frozenset[str] = frozenset({"wiki", "news", "scan", "breach", "data_broker"})


def get_paper_family(tool_name: str) -> str:
    """Return the family of *tool_name* under the paper's six-family scheme."""
    family = get_family(tool_name)
    return family if family in PAPER_FAMILIES else "other"


def get_seed_tools(target_type: str) -> list[str]:
    """Return the seed tool list for *target_type*, or the 'query' default."""
    return SEED_TOOLS.get(target_type, SEED_TOOLS["query"])
