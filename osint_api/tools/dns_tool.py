"""
DNS investigation tools — 6 tools, no API key required.

Uses dnspython for full record-type support and asyncio.to_thread for
non-blocking execution of synchronous DNS resolver calls.

Tools:
  dns_lookup        — A, AAAA, MX, TXT, NS, SOA, CNAME, SRV records
  dns_reverse       — PTR reverse lookup for an IP address
  dns_email_security — SPF, DMARC, DKIM analysis with risk scoring
  dns_spf_chain     — Recursively resolve SPF include chains
  dns_srv_discover  — SRV service discovery (Autodiscover, LDAP, Kerberos, SIP)
  dns_wildcard_check — Detect wildcard DNS via random subdomain probing
"""
from __future__ import annotations

import asyncio
import random
import re
import string
from datetime import datetime, timezone
from typing import Any

import dns.resolver
import dns.reversename
import dns.exception

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_RESOLVER = dns.resolver.Resolver()
_RESOLVER.timeout = 5
_RESOLVER.lifetime = 10


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _resolve(name: str, rdtype: str) -> list[str]:
    try:
        answers = _RESOLVER.resolve(name, rdtype)
        return [r.to_text() for r in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except Exception:
        return []


# ── Tool 1: Full DNS lookup ────────────────────────────────────────────────────

class DNSLookupTool(BaseTool):
    info = ToolInfo(
        name="dns_lookup",
        description="Resolves A, AAAA, MX, TXT, NS, SOA, CNAME, and SRV records for a domain.",
        supported_target_types=["domain", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 10, **kwargs: Any) -> ToolResult:
        rdtypes = kwargs.get("types", ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME"])
        records: dict[str, list[str]] = {}
        for rt in rdtypes:
            result = await asyncio.to_thread(_resolve, target, rt)
            if result:
                records[rt] = result

        if not records:
            return ToolResult(source="dns_lookup", query=target, success=True,
                              hits=[], metadata={"note": "No DNS records found."})

        lines = [f"{rtype}: {', '.join(vals)}" for rtype, vals in records.items()]
        summary = f"DNS records for {target}: " + " | ".join(lines[:8])

        return ToolResult(
            source="dns_lookup", query=target, success=True,
            hits=[EvidenceHit(
                entity=target, entity_type="dns_records",
                title=f"DNS: {target}", summary=summary, confidence=0.95,
                timestamp=_utc_now(), raw=records,
            )],
            metadata={"record_types_found": list(records.keys())},
        )


# ── Tool 2: Reverse DNS ────────────────────────────────────────────────────────

class DNSReverseTool(BaseTool):
    info = ToolInfo(
        name="dns_reverse",
        description="PTR reverse DNS lookup for an IP address.",
        supported_target_types=["ip", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "ip",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        def _reverse(ip: str) -> list[str]:
            try:
                rev = dns.reversename.from_address(ip)
                answers = _RESOLVER.resolve(rev, "PTR")
                return [r.to_text().rstrip(".") for r in answers]
            except Exception:
                return []

        ptrs = await asyncio.to_thread(_reverse, target)
        if not ptrs:
            return ToolResult(source="dns_reverse", query=target, success=True,
                              hits=[], metadata={"note": "No PTR record found."})

        summary = f"Reverse DNS for {target}: {', '.join(ptrs)}"
        return ToolResult(
            source="dns_reverse", query=target, success=True,
            hits=[EvidenceHit(entity=target, entity_type="ptr_record",
                              title=ptrs[0], summary=summary, confidence=0.90,
                              timestamp=_utc_now(), raw={"ptrs": ptrs})],
            metadata={"hostnames": ptrs},
        )


# ── Tool 3: Email security (SPF / DMARC / DKIM) ───────────────────────────────

def _parse_spf(txt_records: list[str]) -> str | None:
    for r in txt_records:
        if r.strip('"').startswith("v=spf1"):
            return r.strip('"')
    return None


def _parse_dmarc(txt_records: list[str]) -> str | None:
    for r in txt_records:
        if "v=DMARC1" in r:
            return r.strip('"')
    return None


def _dmarc_policy(dmarc: str) -> str:
    m = re.search(r"\bp=(\w+)", dmarc)
    return m.group(1) if m else "none"


class DNSEmailSecurityTool(BaseTool):
    info = ToolInfo(
        name="dns_email_security",
        description=(
            "Analyzes email security posture: SPF, DMARC, and DKIM records with risk scoring. "
            "Identifies misconfigured or missing protections that enable spoofing."
        ),
        supported_target_types=["domain", "email", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        domain = target.split("@")[-1] if "@" in target else target

        # Parallel DNS queries
        txt, dmarc_txt = await asyncio.gather(
            asyncio.to_thread(_resolve, domain, "TXT"),
            asyncio.to_thread(_resolve, f"_dmarc.{domain}", "TXT"),
        )

        spf = _parse_spf(txt)
        dmarc = _parse_dmarc(dmarc_txt)

        # DKIM — check common selectors
        dkim_found: list[str] = []
        for selector in ("default", "google", "mail", "k1", "s1", "selector1", "selector2"):
            recs = await asyncio.to_thread(_resolve, f"{selector}._domainkey.{domain}", "TXT")
            if any("v=DKIM1" in r for r in recs):
                dkim_found.append(selector)

        # Risk scoring
        risk_score = 0
        findings: list[str] = []

        if not spf:
            risk_score += 30
            findings.append("FAIL: No SPF record — domain can be spoofed by anyone")
        else:
            if "+all" in spf:
                risk_score += 25
                findings.append("WARN: SPF uses +all — allows any server to send as this domain")
            elif "~all" in spf:
                risk_score += 10
                findings.append("WARN: SPF softfail (~all) — weak enforcement")
            else:
                findings.append(f"PASS: SPF configured ({spf[:80]})")

        if not dmarc:
            risk_score += 30
            findings.append("FAIL: No DMARC record — no enforcement policy")
        else:
            policy = _dmarc_policy(dmarc)
            if policy == "none":
                risk_score += 20
                findings.append(f"WARN: DMARC p=none — monitor only, no enforcement")
            elif policy == "quarantine":
                risk_score += 5
                findings.append("PASS: DMARC p=quarantine — suspicious mail quarantined")
            else:
                findings.append("PASS: DMARC p=reject — strongest enforcement")

        if not dkim_found:
            risk_score += 15
            findings.append("WARN: No DKIM selectors found (checked common names)")
        else:
            findings.append(f"PASS: DKIM found (selectors: {', '.join(dkim_found)})")

        risk_level = "HIGH" if risk_score >= 50 else "MEDIUM" if risk_score >= 20 else "LOW"

        summary = (
            f"Email security for {domain} — Risk: {risk_level} (score {risk_score}/100). "
            + " | ".join(findings)
        )

        return ToolResult(
            source="dns_email_security", query=target, success=True,
            hits=[EvidenceHit(
                entity=domain, entity_type="email_security",
                title=f"Email Security: {domain} ({risk_level} risk)",
                summary=summary, confidence=0.90,
                timestamp=_utc_now(),
                raw={"spf": spf, "dmarc": dmarc, "dkim_selectors": dkim_found,
                     "risk_score": risk_score, "findings": findings},
            )],
            metadata={"risk_level": risk_level, "risk_score": risk_score,
                      "spf_present": spf is not None, "dmarc_present": dmarc is not None,
                      "dkim_found": dkim_found},
        )


# ── Tool 4: SPF chain resolver ────────────────────────────────────────────────

def _resolve_spf_chain(domain: str, depth: int = 0, visited: set | None = None) -> dict[str, Any]:
    if visited is None:
        visited = set()
    if domain in visited or depth > 5:
        return {"domain": domain, "spf": None, "includes": [], "note": "cycle or max depth"}
    visited.add(domain)

    txt_records = _resolve(domain, "TXT")
    spf = _parse_spf(txt_records)
    includes: list[dict] = []

    if spf:
        for match in re.finditer(r"include:(\S+)", spf):
            inc_domain = match.group(1)
            includes.append(_resolve_spf_chain(inc_domain, depth + 1, visited))

    return {"domain": domain, "spf": spf, "includes": includes}


class DNSSPFChainTool(BaseTool):
    info = ToolInfo(
        name="dns_spf_chain",
        description="Recursively resolves SPF include chains to map all authorized mail senders.",
        supported_target_types=["domain", "email", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        domain = target.split("@")[-1] if "@" in target else target
        chain = await asyncio.to_thread(_resolve_spf_chain, domain)

        def _flatten(node: dict, depth: int = 0) -> list[str]:
            lines = ["  " * depth + f"{node['domain']}: {node.get('spf', 'no SPF')[:80] if node.get('spf') else 'no SPF'}"]
            for inc in node.get("includes", []):
                lines.extend(_flatten(inc, depth + 1))
            return lines

        chain_lines = _flatten(chain)
        summary = f"SPF chain for {domain} ({len(chain_lines)} nodes): " + "; ".join(chain_lines[:5])

        return ToolResult(
            source="dns_spf_chain", query=target, success=True,
            hits=[EvidenceHit(
                entity=domain, entity_type="spf_chain",
                title=f"SPF chain: {domain}",
                summary=summary, confidence=0.85,
                timestamp=_utc_now(), raw=chain,
            )],
            metadata={"chain_depth": len(chain_lines)},
        )


# ── Tool 5: SRV service discovery ─────────────────────────────────────────────

_SRV_SERVICES = [
    ("_autodiscover._tcp", "Exchange/Autodiscover"),
    ("_ldap._tcp", "LDAP"),
    ("_kerberos._tcp", "Kerberos"),
    ("_kerberos._udp", "Kerberos UDP"),
    ("_kpasswd._tcp", "Kpasswd"),
    ("_sip._tcp", "SIP"),
    ("_sip._udp", "SIP UDP"),
    ("_xmpp-server._tcp", "XMPP"),
    ("_imap._tcp", "IMAP"),
    ("_imaps._tcp", "IMAPS"),
    ("_submission._tcp", "SMTP Submission"),
]


class DNSSRVDiscoverTool(BaseTool):
    info = ToolInfo(
        name="dns_srv_discover",
        description=(
            "Discovers services via SRV records: Exchange/Autodiscover, LDAP, Kerberos, "
            "SIP, XMPP, IMAP. Useful for mapping corporate infrastructure."
        ),
        supported_target_types=["domain", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 10, **kwargs: Any) -> ToolResult:
        found: list[dict[str, Any]] = []

        async def check_srv(prefix: str, label: str) -> None:
            name = f"{prefix}.{target}"
            records = await asyncio.to_thread(_resolve, name, "SRV")
            if records:
                for r in records:
                    found.append({"service": label, "name": name, "record": r})

        await asyncio.gather(*[check_srv(p, l) for p, l in _SRV_SERVICES])

        if not found:
            return ToolResult(source="dns_srv_discover", query=target, success=True,
                              hits=[], metadata={"note": "No SRV records found."})

        summary = (
            f"SRV services discovered for {target} ({len(found)} records): "
            + ", ".join(f"{f['service']}" for f in found[:6])
        )
        return ToolResult(
            source="dns_srv_discover", query=target, success=True,
            hits=[EvidenceHit(
                entity=target, entity_type="srv_records",
                title=f"SRV Services: {target}",
                summary=summary, confidence=0.90,
                timestamp=_utc_now(), raw={"services": found},
            )],
            metadata={"services_found": list({f["service"] for f in found})},
        )


# ── Tool 6: Wildcard DNS check ─────────────────────────────────────────────────

class DNSWildcardTool(BaseTool):
    info = ToolInfo(
        name="dns_wildcard_check",
        description=(
            "Detects wildcard DNS by probing random subdomains. "
            "A wildcard resolves all subdomains, which can impact security assessments."
        ),
        supported_target_types=["domain", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "domain",
                  max_results: int = 5, **kwargs: Any) -> ToolResult:
        def _random_sub() -> str:
            return "".join(random.choices(string.ascii_lowercase, k=16))

        probes = [f"{_random_sub()}.{target}" for _ in range(3)]
        results = await asyncio.gather(*[
            asyncio.to_thread(_resolve, p, "A") for p in probes
        ])

        resolved = [ip for ips in results for ip in ips]
        is_wildcard = len(resolved) > 0

        summary = (
            f"{'WILDCARD DETECTED' if is_wildcard else 'No wildcard'} for {target}. "
            f"Random probes resolved to: {', '.join(set(resolved))}" if is_wildcard else
            f"No wildcard DNS on {target} — random subdomains do not resolve."
        )

        return ToolResult(
            source="dns_wildcard_check", query=target, success=True,
            hits=[EvidenceHit(
                entity=target, entity_type="dns_wildcard",
                title=f"Wildcard: {'YES' if is_wildcard else 'NO'} — {target}",
                summary=summary,
                confidence=0.90,
                timestamp=_utc_now(),
                raw={"is_wildcard": is_wildcard, "probes": probes, "resolved_ips": list(set(resolved))},
            )],
            metadata={"is_wildcard": is_wildcard, "resolved_ips": list(set(resolved))},
        )
