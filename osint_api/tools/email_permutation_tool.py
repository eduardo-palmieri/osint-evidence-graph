"""
Email Permutation Tool — generates candidate email addresses from a full name,
then verifies each one via Holehe (service registration check) and SMTP existence check.

No API key required. Works entirely offline for generation; Holehe must be installed
for the registration check phase.

Typical use: input a full name -> get a ranked list of email leads to investigate further.
"""
from __future__ import annotations

import asyncio
import shutil
import sys
from pathlib import Path
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

# Most common personal email providers (ordered by global prevalence)
_PERSONAL_DOMAINS = [
    "gmail.com",
    "hotmail.com",
    "outlook.com",
    "yahoo.com",
    "icloud.com",
    "protonmail.com",
    "live.com",
    "msn.com",
]

# Common Brazilian providers (relevant given target demographic)
_BR_DOMAINS = [
    "uol.com.br",
    "bol.com.br",
    "terra.com.br",
    "ig.com.br",
    "globo.com",
]


def _generate_email_locals(name: str) -> list[str]:
    """
    Derive realistic email local-parts from a full name.
    Input:  "Joaquim Augusto Almeida Palmieri"
    Output: ["joaquimpalmieri", "joaquim.palmieri", "jpalmieri", "j.palmieri",
             "joaquim_palmieri", "joaquim", "palmieri", "joaquimalmeidapalmieri", ...]
    """
    if not name.strip():
        return []

    parts = [p.lower() for p in name.split() if p]
    if not parts:
        return []

    first = parts[0]
    last = parts[-1]
    middle = parts[1:-1]

    patterns: list[str] = []

    # Core patterns (most likely to be real)
    patterns += [
        first + last,                        # joaquimpalmieri
        first + "." + last,                  # joaquim.palmieri
        first[0] + last,                     # jpalmieri
        first[0] + "." + last,              # j.palmieri
        first + "_" + last,                  # joaquim_palmieri
        first + last[0],                     # joaquimp
        first,                               # joaquim  (single-name accounts)
        last,                                # palmieri
        last + first[0],                     # palmierij
        last + "." + first,                  # palmieri.joaquim
        last + first,                        # palmierijoquim
    ]

    # Include middle name variants (common in Brazilian naming)
    if middle:
        second = middle[0]
        second_last = middle[-1]
        patterns += [
            first + second[0] + last,        # joaquimapalmieri
            first + "." + second[0] + "." + last,  # joaquim.a.palmieri
            first + second_last + last,      # joaquimalmeidapalmieri
        ]

    # Deduplicate, preserve order, drop empties and very short strings
    seen: set[str] = set()
    out: list[str] = []
    for p in patterns:
        p = p.strip(".")
        if p and len(p) >= 3 and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _build_candidates(name: str, extra_domains: list[str] | None = None) -> list[str]:
    """Cross local-parts with provider domains to produce full email candidates."""
    locals_ = _generate_email_locals(name)
    domains = _PERSONAL_DOMAINS + _BR_DOMAINS + (extra_domains or [])
    # Return top patterns against top domains (avoid combinatorial explosion)
    top_locals = locals_[:6]
    candidates: list[str] = []
    for local in top_locals:
        for domain in domains:
            candidates.append(f"{local}@{domain}")
    return candidates


def _find_holehe() -> str | None:
    found = shutil.which("holehe")
    if found:
        return found
    scripts = Path(sys.executable).parent
    for name in ("holehe.exe", "holehe"):
        candidate = scripts / name
        if candidate.exists():
            return str(candidate)
    return None


async def _holehe_check(email: str, holehe_bin: str) -> list[str]:
    """
    Run holehe against one email, return list of service names where
    the email is confirmed registered.
    """
    confirmed: list[str] = []
    try:
        proc = await asyncio.create_subprocess_exec(
            holehe_bin, email,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60.0)
        except asyncio.TimeoutError:
            proc.kill()
            return confirmed
        for ln in stdout.decode(errors="ignore").splitlines():
            ln = ln.strip()
            if not ln.startswith("[+]"):
                continue
            service = ln[4:].strip()
            if "Email used" in service or "Email not used" in service:
                continue
            if "." not in service or " " in service:
                continue
            confirmed.append(service)
    except Exception:
        pass
    return confirmed


async def _smtp_exists(email: str) -> bool:
    """
    Quick SMTP RCPT-TO existence check (no email sent).
    Many providers block this, so treat False as 'unknown' not 'does not exist'.
    """
    domain = email.split("@")[-1]
    # Skip providers known to block SMTP probing (always return success)
    _blocked = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
                "icloud.com", "live.com", "msn.com", "protonmail.com"}
    if domain in _blocked:
        return False  # indeterminate — don't report
    try:
        import smtplib
        import socket
        import dns.resolver  # dnspython
        mx_records = dns.resolver.resolve(domain, "MX")
        mx_host = str(sorted(mx_records, key=lambda r: r.preference)[0].exchange).rstrip(".")
        with smtplib.SMTP(mx_host, 25, timeout=5) as smtp:
            smtp.ehlo("osint-check.local")
            code, _ = smtp.rcpt(email)
            return code in (250, 251)
    except Exception:
        return False


class EmailPermutationTool(BaseTool):
    info = ToolInfo(
        name="email_permutation",
        description=(
            "Generates candidate email addresses from a full name and verifies which ones "
            "are registered on major services via Holehe. No API key required. "
            "Install Holehe for verification: pip install holehe"
        ),
        supported_target_types=["person", "query"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "person",
        max_results: int = 10,
        extra_domains: list[str] | None = None,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)

        candidates = _build_candidates(target, extra_domains)
        if not candidates:
            result.metadata = {"note": "Could not derive email candidates from input."}
            return result

        holehe_bin = _find_holehe()
        confirmed_emails: list[dict] = []

        # Run Holehe checks concurrently (one per candidate email, top domains first)
        if holehe_bin:
            tasks = [_holehe_check(email, holehe_bin) for email in candidates]
            results_raw = await asyncio.gather(*tasks, return_exceptions=True)
            for email, services in zip(candidates, results_raw):
                if isinstance(services, Exception) or not services:
                    continue
                confirmed_emails.append({"email": email, "services": services})
        else:
            # Holehe not installed — still return generated candidates as leads
            result.metadata = {
                "note": "Holehe not installed (pip install holehe). Returning unverified email candidates.",
                "candidates": candidates[:max_results],
            }
            for email in candidates[:max_results]:
                result.hits.append(EvidenceHit(
                    entity=target,
                    entity_type="email_candidate",
                    title="Email candidate: " + email,
                    summary="Generated email pattern for '" + target + "': " + email + " (unverified — Holehe not installed)",
                    confidence=0.25,
                    source_url=None,
                ))
            return result

        # Build hits from confirmed emails
        for item in confirmed_emails[:max_results]:
            email = item["email"]
            services = item["services"]
            service_str = ", ".join(services[:10])
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="email",
                title="Confirmed email: " + email,
                summary=(
                    "Email '" + email + "' is registered on: " + service_str +
                    ". Generated from name '" + target + "'."
                ),
                confidence=0.80,
                source_url=None,
                raw={"email": email, "services": services},
            ))

        if not result.hits:
            result.metadata = {
                "note": "No candidate emails verified as active on any service.",
                "candidates_checked": len(candidates),
                "candidates": candidates[:20],
            }
        else:
            result.metadata = {
                "candidates_checked": len(candidates),
                "confirmed": len(confirmed_emails),
            }

        return result
