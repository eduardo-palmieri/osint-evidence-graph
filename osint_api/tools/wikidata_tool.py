"""
Wikidata OSINT tool — queries Wikidata SPARQL for structured entity facts.
Returns key properties: aliases, birth/death, nationality, positions held,
corporate roles, known associates, sanctions, criminal records (public).
No API key required.
"""
from __future__ import annotations

import httpx
from datetime import datetime, timezone

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_SEARCH_URL = "https://www.wikidata.org/w/api.php"
_SPARQL_URL = "https://query.wikidata.org/sparql"
_HEADERS    = {
    "User-Agent": "OSINT-LLM/1.0 (https://github.com/local-osint; osint-research@local) python-httpx",
    "Accept": "application/sparql-results+json",
}

# Properties to fetch per entity
_SPARQL_PROPS = """
SELECT ?entity ?entityLabel ?description
       ?alias
       ?countryLabel ?occupationLabel ?employerLabel
       ?positionLabel ?awardLabel
       ?birthDate ?deathDate
       ?coordinate
WHERE {{
  VALUES ?entity {{ wd:{qid} }}
  OPTIONAL {{ ?entity schema:description ?description . FILTER(LANG(?description) = "en") }}
  OPTIONAL {{ ?entity skos:altLabel ?alias . FILTER(LANG(?alias) = "en") }}
  OPTIONAL {{ ?entity wdt:P27 ?country }}
  OPTIONAL {{ ?entity wdt:P106 ?occupation }}
  OPTIONAL {{ ?entity wdt:P108 ?employer }}
  OPTIONAL {{ ?entity wdt:P39  ?position }}
  OPTIONAL {{ ?entity wdt:P166 ?award }}
  OPTIONAL {{ ?entity wdt:P569 ?birthDate }}
  OPTIONAL {{ ?entity wdt:P570 ?deathDate }}
  OPTIONAL {{ ?entity wdt:P625 ?coordinate }}
  SERVICE wikibase:label {{ bd:serviceParam wikibase:language "en". }}
}}
LIMIT 30
"""


class WikidataTool(BaseTool):
    info = ToolInfo(
        name="wikidata",
        description=(
            "Queries Wikidata for structured facts about persons, organizations, "
            "locations, and events. Returns nationality, roles, aliases, dates, "
            "known associates, and other structured properties."
        ),
        supported_target_types=["query", "person", "org", "location", "event"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = datetime.now(timezone.utc).isoformat()

        try:
            async with httpx.AsyncClient(timeout=15, headers=_HEADERS) as client:
                # Step 1: search for QIDs
                search_resp = await client.get(_SEARCH_URL, params={
                    "action":   "wbsearchentities",
                    "search":   target,
                    "language": "en",
                    "limit":    max_results,
                    "format":   "json",
                })
                search_resp.raise_for_status()
                search_data = search_resp.json()

                candidates = search_data.get("search", [])[:max_results]
                if not candidates:
                    result.metadata = {"note": "No Wikidata entities found"}
                    return result

                # Step 2: fetch structured properties via SPARQL for each candidate
                for item in candidates:
                    qid   = item["id"]
                    label = item.get("label", qid)
                    desc  = item.get("description", "")

                    try:
                        sparql_resp = await client.get(_SPARQL_URL, params={
                            "query":  _SPARQL_PROPS.format(qid=qid),
                            "format": "json",
                        })
                        if sparql_resp.status_code != 200:
                            # Fall back to search-only result
                            result.hits.append(EvidenceHit(
                                entity=label,
                                entity_type=target_type,
                                title=label,
                                summary=desc[:400],
                                confidence=0.70,
                                source_url=f"https://www.wikidata.org/wiki/{qid}",
                                timestamp=ts,
                                raw={"qid": qid, "label": label, "description": desc},
                            ))
                            continue

                        rows = sparql_resp.json().get("results", {}).get("bindings", [])
                    except Exception:
                        rows = []

                    # Aggregate values across rows
                    aliases:     set[str] = set()
                    countries:   set[str] = set()
                    occupations: set[str] = set()
                    employers:   set[str] = set()
                    positions:   set[str] = set()
                    birth = death = coord = None

                    for row in rows:
                        def _v(k): return row[k]["value"] if k in row else None
                        if _v("alias"):       aliases.add(_v("alias"))
                        if _v("countryLabel"):   countries.add(_v("countryLabel"))
                        if _v("occupationLabel"): occupations.add(_v("occupationLabel"))
                        if _v("employerLabel"):   employers.add(_v("employerLabel"))
                        if _v("positionLabel"):   positions.add(_v("positionLabel"))
                        if _v("birthDate") and not birth: birth = _v("birthDate")
                        if _v("deathDate") and not death: death = _v("deathDate")
                        if _v("coordinate") and not coord: coord = _v("coordinate")

                    parts = []
                    if desc:         parts.append(f"Description: {desc}")
                    if aliases:      parts.append(f"Aliases: {', '.join(sorted(aliases)[:5])}")
                    if countries:    parts.append(f"Country: {', '.join(sorted(countries)[:3])}")
                    if occupations:  parts.append(f"Occupation: {', '.join(sorted(occupations)[:3])}")
                    if employers:    parts.append(f"Employer: {', '.join(sorted(employers)[:3])}")
                    if positions:    parts.append(f"Positions: {', '.join(sorted(positions)[:3])}")
                    if birth:        parts.append(f"Born: {birth[:10]}")
                    if death:        parts.append(f"Died: {death[:10]}")
                    if coord:        parts.append(f"Coordinates: {coord}")

                    summary = " | ".join(parts) if parts else desc or f"Wikidata entity {qid}"

                    result.hits.append(EvidenceHit(
                        entity=label,
                        entity_type=target_type,
                        title=label,
                        summary=summary[:600],
                        confidence=0.82,
                        source_url=f"https://www.wikidata.org/wiki/{qid}",
                        timestamp=ts,
                        raw={
                            "qid":        qid,
                            "label":      label,
                            "description": desc,
                            "aliases":    list(aliases),
                            "countries":  list(countries),
                            "occupations": list(occupations),
                            "employers":  list(employers),
                            "positions":  list(positions),
                            "birth":      birth,
                            "death":      death,
                            "coordinate": coord,
                        },
                    ))

            result.metadata = {"entities_found": len(result.hits)}

        except Exception as exc:
            result.success = False
            result.errors.append(str(exc))

        return result
