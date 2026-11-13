"""
POST /extract — Indicator of Compromise (IOC) extraction from raw text.

Fast, deterministic, regex-based. No model inference required.
Supports 12 IOC types with calibrated confidence scores.

IOC types and confidence:
  cve_id      0.95  — CVE-YYYY-NNNN (extremely specific format)
  mitre_id    0.95  — T1234 or T1234.001
  sha256      0.90  — 64 hex chars (hash length is discriminative)
  url         0.90  — http/https URLs
  sha1        0.85  — 40 hex chars
  email       0.85  — standard email format
  md5         0.80  — 32 hex chars (more collision risk with other hex strings)
  ip_v4       0.80  — IPv4 (could match version numbers — filtered by range)
  asn         0.85  — AS12345
  btc_address 0.75  — Bitcoin address heuristic
  domain      0.70  — FQDN (higher false-positive risk)
  ip_v6       0.80  — abbreviated IPv6
"""
from __future__ import annotations

import re
from collections import defaultdict

from fastapi import APIRouter

from osint_api.middleware.rate_limiter import RateLimitedDep
from osint_api.schemas import ExtractRequest, ExtractResponse, IOCHit, IOCType

router = APIRouter(prefix="/extract", tags=["extract"])


# ── IOC patterns ──────────────────────────────────────────────────────────────

_PATTERNS: list[tuple[IOCType, re.Pattern[str], float]] = [
    ("cve_id",
     re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE),
     0.95),
    ("mitre_id",
     re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
     0.95),
    ("sha256",
     re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE),
     0.90),
    ("url",
     re.compile(r"https?://[^\s<>\"{}|\\^`\[\]]{4,}"),
     0.90),
    ("sha1",
     re.compile(r"\b[a-f0-9]{40}\b", re.IGNORECASE),
     0.85),
    ("email",
     re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
     0.85),
    ("asn",
     re.compile(r"\bAS\d{1,10}\b"),
     0.85),
    ("md5",
     re.compile(r"\b[a-f0-9]{32}\b", re.IGNORECASE),
     0.80),
    ("ip_v4",
     re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
     0.80),
    ("ip_v6",
     re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"),
     0.80),
    ("btc_address",
     re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
     0.75),
    ("domain",
     re.compile(
         r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)"
         r"+(?:com|net|org|io|gov|edu|mil|int|co|uk|de|ru|cn|jp|fr|it"
         r"|nl|se|no|au|ca|br|in|sg|onion|xyz|info|biz|me|tv)\b",
         re.IGNORECASE,
     ),
     0.70),
]

# SHA-256/SHA-1/MD5 are mutually exclusive for a given match — apply longest-first
# to prevent a 64-char hash from also matching sha1 or md5 sub-patterns.
_HASH_TYPES: frozenset[IOCType] = frozenset({"sha256", "sha1", "md5"})


def _extract_iocs(
    text: str,
    types: list[IOCType] | None,
    include_context: bool,
    context_window: int,
    deduplicate: bool,
) -> list[IOCHit]:
    active = frozenset(types) if types else None
    hits: list[IOCHit] = []
    seen_spans: set[tuple[int, int]] = set()        # avoid double-matching same span
    seen_values: dict[IOCType, set[str]] = defaultdict(set)  # for deduplication

    for ioc_type, pattern, confidence in _PATTERNS:
        if active and ioc_type not in active:
            continue

        for m in pattern.finditer(text):
            start, end = m.start(), m.end()
            value = m.group(0)

            # Skip spans already claimed by a higher-priority pattern
            if any(s <= start < e or s < end <= e for s, e in seen_spans):
                continue

            # Deduplication within type
            if deduplicate and value.lower() in seen_values[ioc_type]:
                continue

            # For domain: skip matches that look like file extensions or version strings
            if ioc_type == "domain":
                if len(value) < 4 or value.count(".") < 1:
                    continue
                # Skip if it's part of an already-matched URL
                if any(text[max(0, s):e].startswith("http") for s, e in seen_spans):
                    continue

            seen_spans.add((start, end))
            if deduplicate:
                seen_values[ioc_type].add(value.lower())

            context: str | None = None
            if include_context:
                ctx_start = max(0, start - context_window)
                ctx_end = min(len(text), end + context_window)
                snippet = text[ctx_start:ctx_end]
                # Mark the IOC within the snippet
                local_start = start - ctx_start
                local_end = end - ctx_start
                context = (
                    snippet[:local_start]
                    + "«"
                    + snippet[local_start:local_end]
                    + "»"
                    + snippet[local_end:]
                )

            hits.append(IOCHit(
                type=ioc_type,
                value=value,
                confidence=confidence,
                start=start,
                end=end,
                context=context,
            ))

    hits.sort(key=lambda h: h.start)
    return hits


# ── Route ─────────────────────────────────────────────────────────────────────

@router.post(
    "",
    response_model=ExtractResponse,
    summary="Extract IOCs and entities from text",
    description=(
        "Regex-based extraction — fast and deterministic. No model inference. "
        "Supports CVE IDs, MITRE ATT&CK techniques, IP addresses, domains, "
        "URLs, email addresses, file hashes (MD5/SHA1/SHA256), ASNs, and Bitcoin addresses."
    ),
)
async def extract(req: ExtractRequest, _auth: RateLimitedDep) -> ExtractResponse:
    iocs = _extract_iocs(
        text=req.text,
        types=req.types,
        include_context=req.include_context,
        context_window=req.context_window,
        deduplicate=req.deduplicate,
    )

    summary: dict[str, int] = defaultdict(int)
    for ioc in iocs:
        summary[ioc.type] += 1

    return ExtractResponse(
        iocs=iocs,
        summary=dict(summary),
        total=len(iocs),
        text_length=len(req.text),
    )
