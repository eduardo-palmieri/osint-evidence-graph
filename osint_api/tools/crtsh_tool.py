"""
crt.sh tool — Certificate Transparency subdomain enumeration.

Queries the free crt.sh JSON API which aggregates certificate transparency logs.
Every SSL/TLS certificate ever issued for a domain (and its subdomains) is logged.
This reveals the full subdomain surface without any brute-forcing.

No API key required. Rate limit: be polite (1 req/sec is fine).
API: GET https://crt.sh/?q=%.{domain}&output=json
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://crt.sh"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_names(entry: dict[str, Any]) -> list[str]:
    """Extract all unique names from a certificate entry's common name and SANs."""
    names: set[str] = set()
    for field in ("common_name", "name_value"):
        raw = entry.get(field) or ""
        for name in str(raw).replace("\\n", "\n").split("\n"):
            name = name.strip().lower()
            if name and not name.startswith("*"):
                names.add(name)
    return sorted(names)


class CRTShTool(BaseTool):
    info = ToolInfo(
        name="crt_sh",
        description=(
            "Queries crt.sh certificate transparency logs to enumerate subdomains "
            "and certificate history for a domain. Free, no API key required."
        ),
        supported_target_types=["domain", "query"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "domain",
        max_results: int = 20,
        **kwargs: Any,
    ) -> ToolResult:
        # Strip leading wildcard if user passed *.example.com
        domain = target.lstrip("*.").strip()
        query = f"%.{domain}"   # % = wildcard prefix in crt.sh

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(
                    _BASE,
                    params={"q": query, "output": "json"},
                    headers={"Accept": "application/json"},
                )
                resp.raise_for_status()
                entries = resp.json()
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="crt_sh", query=target, success=False,
                    errors=[f"HTTP {exc.response.status_code}: {exc.response.reason_phrase or 'error'}"],
                )
            except Exception as exc:
                msg = str(exc) or f"{type(exc).__name__}"
                return ToolResult(source="crt_sh", query=target, success=False, errors=[msg])

        # Deduplicate subdomains across all cert entries
        seen: set[str] = set()
        subdomain_hits: list[tuple[str, dict[str, Any]]] = []
        for entry in entries:
            for name in _extract_names(entry):
                if name not in seen and domain in name:
                    seen.add(name)
                    subdomain_hits.append((name, entry))

        subdomain_hits = subdomain_hits[:max_results]
        hits: list[EvidenceHit] = []

        for subdomain, entry in subdomain_hits:
            issuer = entry.get("issuer_name", "")
            not_before = (entry.get("not_before") or "")[:10]
            not_after = (entry.get("not_after") or "")[:10]
            cert_id = entry.get("id", "")

            summary = (
                f"Subdomain found in certificate transparency: {subdomain}. "
                + (f"Issuer: {issuer[:60]}. " if issuer else "")
                + (f"Valid: {not_before} to {not_after}." if not_before else "")
            )

            hits.append(EvidenceHit(
                entity=subdomain,
                entity_type="subdomain",
                title=subdomain,
                summary=summary.strip(),
                confidence=0.85,
                source_url=f"https://crt.sh/?id={cert_id}" if cert_id else None,
                timestamp=not_before or _utc_now(),
                raw=entry,
            ))

        return ToolResult(
            source="crt_sh",
            query=target,
            success=True,
            hits=hits,
            metadata={
                "total_certificates": len(entries),
                "unique_subdomains": len(seen),
                "returned": len(hits),
            },
        )
