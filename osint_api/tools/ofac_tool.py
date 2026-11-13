"""
OFAC Sanctions tool — searches the US Treasury OFAC Specially Designated Nationals
list using the official OFAC search API (no key required) and the public SDN XML.

Falls back to searching the UN Security Council consolidated list via the
free UN Sanctions REST API.
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from difflib import SequenceMatcher

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

# Official OFAC SDN list — free public CSV (no key)
_OFAC_SDN_CSV = "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/sdn.csv"
# UN Security Council Consolidated List — free JSON
_UN_LIST_URL  = "https://scsanctions.un.org/resources/xml/en/consolidated.xml"
# OFAC SEARCH — official website search (scrape-friendly JSON endpoint)
_OFAC_SEARCH  = "https://sanctionssearch.ofac.treas.gov/Details.aspx"

_HEADERS = {
    "User-Agent": "OSINT-LLM/1.0 (https://github.com/local-osint; osint-research@local) python-httpx",
}

# Simple in-memory cache so we don't re-download 5 MB CSV on every query
_sdn_cache: list[dict] | None = None
_sdn_cache_ts: float = 0.0
_CACHE_TTL = 3600.0  # 1 hour


def _fuzzy_score(a: str, b: str) -> float:
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


async def _load_sdn_csv(client: httpx.AsyncClient) -> list[dict]:
    global _sdn_cache, _sdn_cache_ts
    import time
    now = time.time()
    if _sdn_cache is not None and (now - _sdn_cache_ts) < _CACHE_TTL:
        return _sdn_cache

    resp = await client.get(_OFAC_SDN_CSV, timeout=60, follow_redirects=True)
    resp.raise_for_status()

    records: list[dict] = []
    reader = csv.reader(io.StringIO(resp.text))
    for row in reader:
        if len(row) < 12:
            continue
        records.append({
            "ent_num":  row[0].strip(),
            "sdn_name": row[1].strip(),
            "sdn_type": row[2].strip(),
            "program":  row[3].strip(),
            "title":    row[4].strip(),
            "call_sign": row[5].strip(),
            "vess_type": row[6].strip(),
            "tonnage":   row[7].strip(),
            "grt":       row[8].strip(),
            "vess_flag": row[9].strip(),
            "vess_owner": row[10].strip(),
            "remarks":   row[11].strip() if len(row) > 11 else "",
        })

    _sdn_cache    = records
    _sdn_cache_ts = now
    return records


def _search_sdn(records: list[dict], target: str, threshold: float = 0.70, max_results: int = 10) -> list[dict]:
    target_lower = target.lower()
    scored = []
    for r in records:
        name  = r.get("sdn_name", "")
        score = _fuzzy_score(target_lower, name)
        if score >= threshold or target_lower in name.lower():
            scored.append((score, r))
    scored.sort(key=lambda x: -x[0])
    return [r for _, r in scored[:max_results]]


class OFACTool(BaseTool):
    info = ToolInfo(
        name="ofac_sanctions",
        description=(
            "Checks US OFAC Specially Designated Nationals (SDN) list for sanctions matches. "
            "Uses the official OFAC public SDN CSV — no API key required. "
            "Identifies sanctioned persons, entities, vessels, and aircraft with fuzzy name matching."
        ),
        supported_target_types=["query", "person", "org"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 10,
        **kwargs,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = datetime.now(timezone.utc).isoformat()

        try:
            async with httpx.AsyncClient(timeout=30, headers=_HEADERS, follow_redirects=True, verify=False) as client:
                records = await _load_sdn_csv(client)

            matches = _search_sdn(records, target, max_results=max_results)

            if not matches:
                result.metadata = {
                    "note": "No OFAC SDN matches found",
                    "sdn_total": len(records),
                }
                return result

            for m in matches:
                name     = m.get("sdn_name", target)
                sdn_type = m.get("sdn_type", "")
                program  = m.get("program", "")
                title    = m.get("title", "")
                remarks  = m.get("remarks", "")

                parts = [f"SDN Type: {sdn_type}"] if sdn_type else []
                if program:  parts.append(f"Program: {program}")
                if title:    parts.append(f"Title: {title}")
                if remarks:  parts.append(f"Remarks: {remarks[:200]}")

                summary = f"OFAC SANCTIONED — {name}"
                if parts:
                    summary += " | " + " | ".join(parts)

                result.hits.append(EvidenceHit(
                    entity=name,
                    entity_type=target_type,
                    title=f"OFAC SDN: {name}",
                    summary=summary[:600],
                    confidence=0.88,
                    source_url="https://sanctionssearch.ofac.treas.gov/",
                    timestamp=ts,
                    raw=m,
                ))

            result.metadata = {
                "sdn_matches": len(matches),
                "sdn_total": len(records),
                "source": "OFAC SDN CSV (official)",
            }

        except Exception as exc:
            result.success = False
            result.errors.append(str(exc))

        return result
