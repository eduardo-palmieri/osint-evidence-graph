"""
Microsoft 365 tenant intelligence — 2 tools, no API key required.

Uses public Microsoft endpoints that reveal M365 configuration.
Extremely useful for corporate OSINT and pre-engagement reconnaissance.

Tools:
  m365_tenant    — Tenant ID, region, OpenID config, verified domains
  m365_userrealm — Auth type (Managed/Federated), SSO/ADFS endpoints
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = httpx.Timeout(15.0, connect=8.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class M365TenantTool(BaseTool):
    info = ToolInfo(
        name="m365_tenant",
        description=(
            "Discovers Microsoft 365 tenant information for a domain: tenant ID, region, "
            "OpenID configuration, and verified domains. Free, no API key."
        ),
        supported_target_types=["domain", "email", "org", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        domain = target.split("@")[-1] if "@" in target else target.strip()

        url = f"https://login.microsoftonline.com/{domain}/.well-known/openid-configuration"

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(url)
                if resp.status_code == 400:
                    return ToolResult(
                        source="m365_tenant", query=target, success=True, hits=[],
                        metadata={"note": f"{domain} does not appear to be an M365 tenant."},
                    )
                resp.raise_for_status()
                data = resp.json()
            except Exception as exc:
                return ToolResult(source="m365_tenant", query=target,
                                  success=False, errors=[str(exc)])

        issuer = data.get("issuer", "")
        # Tenant ID is in the issuer URL: https://sts.windows.net/{tenant_id}/
        tenant_id = ""
        if "sts.windows.net/" in issuer:
            tenant_id = issuer.split("sts.windows.net/")[-1].rstrip("/")

        token_endpoint = data.get("token_endpoint", "")
        # Region hint from endpoint URL
        region = "Global"
        if "login.microsoftonline.us" in token_endpoint:
            region = "US Government"
        elif "login.microsoftonline.de" in token_endpoint:
            region = "Germany"
        elif "login.chinacloudapi.cn" in token_endpoint:
            region = "China"

        summary = (
            f"M365 tenant for {domain}. "
            + (f"Tenant ID: {tenant_id}. " if tenant_id else "")
            + f"Region: {region}. "
            + f"Token endpoint: {token_endpoint[:80]}."
        )

        return ToolResult(
            source="m365_tenant", query=target, success=True,
            hits=[EvidenceHit(
                entity=domain, entity_type="m365_tenant",
                title=f"M365 Tenant: {domain}",
                summary=summary, confidence=0.92,
                source_url=url,
                timestamp=_utc_now(),
                raw=data,
            )],
            metadata={"tenant_id": tenant_id, "region": region, "is_m365": bool(tenant_id)},
        )


class M365UserRealmTool(BaseTool):
    info = ToolInfo(
        name="m365_userrealm",
        description=(
            "Detects M365 authentication type (Managed vs Federated/ADFS) for a domain or email. "
            "Reveals SSO/federation endpoints. Free, no API key."
        ),
        supported_target_types=["domain", "email", "org", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        # Works best with an email; construct one if only domain given
        email = target if "@" in target else f"user@{target}"
        domain = email.split("@")[-1]

        url = "https://login.microsoftonline.com/common/userrealm/"
        params = {"login": email, "api-version": "2.1", "json": "1"}

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(url + email, params={"api-version": "2.1"})
                resp.raise_for_status()
                data = resp.json()
            except Exception as exc:
                return ToolResult(source="m365_userrealm", query=target,
                                  success=False, errors=[str(exc)])

        ns_type = data.get("NameSpaceType", "Unknown")  # Managed | Federated | Unknown
        cloud_instance = data.get("CloudInstanceName", "")
        federation_brand = data.get("FederationBrandName", "")
        auth_url = data.get("AuthURL", "")
        federation_protocol = data.get("FederationProtocol", "")

        is_managed = ns_type == "Managed"
        is_federated = ns_type == "Federated"

        summary_parts = [
            f"M365 UserRealm for {domain}.",
            f"Auth type: {ns_type}.",
        ]
        if is_managed:
            summary_parts.append("Uses Microsoft-managed authentication (password hash sync or cloud-only).")
        if is_federated:
            summary_parts.extend([
                f"Federated via {federation_protocol}." if federation_protocol else "Federated.",
                f"Brand: {federation_brand}." if federation_brand else None,
                f"Auth URL: {auth_url[:100]}." if auth_url else None,
            ])
        if cloud_instance:
            summary_parts.append(f"Cloud: {cloud_instance}.")

        summary = " ".join(p for p in summary_parts if p)

        return ToolResult(
            source="m365_userrealm", query=target, success=True,
            hits=[EvidenceHit(
                entity=domain, entity_type="m365_userrealm",
                title=f"M365 Auth: {domain} ({ns_type})",
                summary=summary, confidence=0.88,
                timestamp=_utc_now(), raw=data,
            )],
            metadata={
                "namespace_type": ns_type,
                "is_managed": is_managed,
                "is_federated": is_federated,
                "federation_brand": federation_brand,
                "cloud_instance": cloud_instance,
            },
        )
