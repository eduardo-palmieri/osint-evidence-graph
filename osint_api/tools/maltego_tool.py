"""
Maltego tool — API wrapper for Maltego transform execution.

Supports two integration modes:

Mode 1 — Maltego Transform API (iTDS / Transform Distribution Server):
  Calls registered Maltego transforms via HTTP POST.
  Requires: OSINT_MALTEGO_API_KEY and OSINT_MALTEGO_SERVER_URL

Mode 2 — Maltego CTAS (Community Transform Application Server):
  Posts to a self-hosted TRX transform server.
  Requires: OSINT_MALTEGO_CTAS_URL (e.g. http://localhost:8080)

Maltego TRX Python library can be installed with:
  pip install maltego-trx

For a Maltego One / commercial license:
  https://www.maltego.com/maltego-one/

API docs:
  https://docs.maltego.com/support/solutions/articles/15000010781
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

# Public Maltego community transforms (no auth required)
_COMMUNITY_TRANSFORMS: dict[str, list[str]] = {
    "domain":   [
        "paterva.whois.2",
        "paterva.dns.1",
        "paterva.mx.1",
    ],
    "ip":       [
        "paterva.whois.ip.2",
        "paterva.reverseip.1",
    ],
    "email":    [
        "paterva.pgp.1",
    ],
    "person":   [
        "paterva.facebook.person.1",
    ],
    "username": [
        "paterva.twitter.person.username.1",
    ],
    "org":      [
        "paterva.companysearch.1",
    ],
    "query":    [
        "paterva.search.google.1",
    ],
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_transform_request(entity_value: str, entity_type: str, transform: str) -> str:
    """Build a Maltego TRX-compatible XML request body."""
    maltego_type_map = {
        "domain":   "maltego.Domain",
        "ip":       "maltego.IPv4Address",
        "email":    "maltego.EmailAddress",
        "person":   "maltego.Person",
        "username": "maltego.Alias",
        "org":      "maltego.Organization",
        "query":    "maltego.Phrase",
    }
    maltego_type = maltego_type_map.get(entity_type, "maltego.Phrase")

    xml = f"""<MaltegoMessage>
  <MaltegoTransformRequestMessage>
    <Entities>
      <Entity Type="{maltego_type}">
        <Value>{entity_value}</Value>
        <Weight>100</Weight>
        <AdditionalFields/>
      </Entity>
    </Entities>
    <Limits SoftLimit="12" HardLimit="12"/>
    <TransformFields/>
  </MaltegoTransformRequestMessage>
</MaltegoMessage>"""
    return xml


def _parse_transform_response(xml_text: str, source_transform: str) -> list[EvidenceHit]:
    """Parse Maltego TRX XML response into EvidenceHits."""
    hits: list[EvidenceHit] = []
    try:
        root = ET.fromstring(xml_text)
        entities_el = root.find(".//Entities")
        if entities_el is None:
            return hits
        for entity in entities_el.findall("Entity"):
            etype = entity.get("Type", "maltego.Unknown")
            value_el = entity.find("Value")
            value = value_el.text if value_el is not None else ""
            if not value:
                continue

            # Gather additional fields as context
            fields: dict[str, str] = {}
            for field in entity.findall(".//Field"):
                fname = field.get("Name", "")
                fval = field.text or ""
                if fname and fval:
                    fields[fname] = fval

            summary_parts = [f"Maltego [{etype}]: {value}"]
            for k, v in list(fields.items())[:4]:
                summary_parts.append(f"{k}: {v}")
            summary = " | ".join(summary_parts)

            hits.append(EvidenceHit(
                entity=value,
                entity_type=etype.split(".")[-1].lower(),
                title=f"{etype}: {value[:60]}",
                summary=summary[:400],
                confidence=0.72,
                source_url=None,
                timestamp=_utc_now(),
                raw={"type": etype, "value": value, "fields": fields, "transform": source_transform},
            ))
    except ET.ParseError:
        pass
    return hits


class MaltegoTool(BaseTool):
    info = ToolInfo(
        name="maltego",
        description=(
            "Executes Maltego transforms for entity relationship mapping. "
            "Discovers linked domains, IPs, emails, social profiles, and organizations "
            "via Maltego's transform network. Requires Maltego CE/One account and "
            "a configured transform server (OSINT_MALTEGO_SERVER_URL)."
        ),
        supported_target_types=["domain", "ip", "email", "person", "username", "org", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    def _server_url(self) -> str | None:
        return getattr(self.settings, "maltego_server_url", None)

    def _api_key(self) -> str | None:
        return getattr(self.settings, "maltego_api_key", None)

    async def run(
        self,
        target: str,
        target_type: str = "domain",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        server_url = self._server_url()
        api_key = self._api_key()

        if not server_url:
            return ToolResult(
                source="maltego", query=target, success=False,
                errors=[
                    "OSINT_MALTEGO_SERVER_URL not set. "
                    "Point to your TRX server or Maltego iTDS endpoint. "
                    "See: https://docs.maltego.com/support/solutions/articles/15000010781"
                ],
            )

        transforms = _COMMUNITY_TRANSFORMS.get(target_type, _COMMUNITY_TRANSFORMS["query"])
        all_hits: list[EvidenceHit] = []

        headers: dict[str, str] = {
            "Content-Type": "application/xml",
            "Accept": "application/xml",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            for transform in transforms:
                if len(all_hits) >= max_results:
                    break
                try:
                    xml_body = _build_transform_request(target, target_type, transform)
                    resp = await client.post(
                        f"{server_url.rstrip('/')}/{transform}",
                        content=xml_body.encode(),
                        headers=headers,
                    )
                    if resp.status_code == 401:
                        return ToolResult(
                            source="maltego", query=target, success=False,
                            errors=["Maltego auth failed — check OSINT_MALTEGO_API_KEY"],
                        )
                    if resp.status_code == 404:
                        continue  # transform not available at this server
                    if resp.status_code != 200:
                        continue

                    hits = _parse_transform_response(resp.text, transform)
                    all_hits.extend(hits)
                except Exception:
                    continue

        if not all_hits:
            return ToolResult(
                source="maltego", query=target, success=False,
                errors=[
                    "No results returned. Ensure transforms are registered at "
                    f"{server_url} and your Maltego license is active."
                ],
            )

        return ToolResult(
            source="maltego",
            query=target,
            success=True,
            hits=all_hits[:max_results],
            metadata={"transforms_run": len(transforms), "server": server_url},
        )
