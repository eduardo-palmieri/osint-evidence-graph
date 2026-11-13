"""
Amass — deep subdomain, ASN, and IP range enumeration.
Gold-standard passive recon tool by OWASP (~15k stars).

Install: https://github.com/owasp-amass/amass/releases
  Windows: download amass_windows_amd64.zip, extract amass.exe, add to PATH
  or set OSINT_AMASS_PATH in .env to the full path of amass.exe

Supported modes:
  domain   → amass enum -passive -d <domain>  (subdomain enumeration)
  org      → amass intel -org "<org>"          (ASN/CIDR discovery)
  ip       → amass intel -asn <asn>            (IP range from ASN, if known)
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = 180  # seconds — passive enum can be slow with many sources


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _find_amass() -> str | None:
    # Try pydantic settings first (reads .env properly)
    try:
        from osint_api.config import get_settings
        override = get_settings().amass_path
    except Exception:
        override = os.environ.get("OSINT_AMASS_PATH")
    if override and Path(override).exists():
        return override

    common = [
        Path.home() / "amass" / "amass.exe",
        Path("C:/amass/amass.exe"),
        Path("C:/tools/amass/amass.exe"),
        Path.home() / "tools" / "amass" / "amass.exe",
        Path.home() / "amass" / "amass",
        Path("C:/amass/amass"),
    ]
    for p in common:
        if p.exists():
            return str(p)

    cmd = "where" if os.name == "nt" else "which"
    for candidate in ("amass", "amass.exe"):
        result = subprocess.run([cmd, candidate], capture_output=True, text=True)
        if result.returncode == 0:
            return result.stdout.strip().splitlines()[0]

    return None


def _parse_json_output(text: str) -> list[dict]:
    """Amass outputs one JSON object per line."""
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return records


def _make_subdomain_hit(rec: dict, target: str) -> EvidenceHit:
    name    = rec.get("name", "")
    domain  = rec.get("domain", target)
    tag     = rec.get("tag", "")
    source  = rec.get("source", "")
    addrs   = rec.get("addresses", [])

    ips = [a.get("ip", "") for a in addrs if a.get("ip")]
    asns = list({a.get("asn") for a in addrs if a.get("asn")})

    parts = [f"Subdomain: {name}"]
    if ips:
        parts.append(f"IPs: {', '.join(ips[:3])}")
    if asns:
        parts.append(f"ASN: {', '.join(str(a) for a in asns)}")
    if source:
        parts.append(f"Source: {source}")

    return EvidenceHit(
        entity=name,
        entity_type="subdomain",
        title=f"Subdomain: {name}",
        summary=". ".join(parts),
        confidence=0.82,
        source_url=None,
        timestamp=_utc_now(),
        raw=rec,
    )


def _make_asn_hit(rec: dict, target: str) -> EvidenceHit:
    asn     = rec.get("asn") or rec.get("name", "")
    cidr    = rec.get("cidr", "")
    desc    = rec.get("description", "") or rec.get("desc", "")
    cc      = rec.get("country_code", "")

    parts = []
    if asn:
        parts.append(f"ASN: {asn}")
    if cidr:
        parts.append(f"CIDR: {cidr}")
    if desc:
        parts.append(f"Description: {desc}")
    if cc:
        parts.append(f"Country: {cc}")

    return EvidenceHit(
        entity=str(asn or target),
        entity_type="asn",
        title=f"ASN/CIDR: {asn} {cidr}".strip(),
        summary=". ".join(parts) if parts else f"ASN record for {target}",
        confidence=0.80,
        source_url=None,
        timestamp=_utc_now(),
        raw=rec,
    )


class AmassTool(BaseTool):
    info = ToolInfo(
        name="amass",
        description=(
            "Amass (OWASP) — deep passive subdomain enumeration, ASN discovery, "
            "and IP range mapping. 50+ passive sources. Requires amass binary on PATH "
            "or OSINT_AMASS_PATH set in .env."
        ),
        supported_target_types=["domain", "org"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "domain",
        max_results: int = 50,
        **kwargs: Any,
    ) -> ToolResult:
        binary = _find_amass()
        if not binary:
            return ToolResult(
                source="amass", query=target, success=False,
                errors=["amass not found. Download from https://github.com/owasp-amass/amass/releases "
                        "or set OSINT_AMASS_PATH in .env"],
            )

        # Build output file path in home dir (avoids permission issues)
        out_path = str(Path.home() / f".osint_amass_{uuid.uuid4().hex[:8]}.json")

        if target_type == "domain":
            cmd = [binary, "enum", "-passive", "-d", target, "-json", out_path]
        elif target_type == "org":
            cmd = [binary, "intel", "-org", target, "-json", out_path]
        else:
            return ToolResult(
                source="amass", query=target, success=True, hits=[],
                metadata={"note": f"Amass does not support target type '{target_type}'."},
            )

        def _run_sync() -> tuple[int, str, str]:
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=_TIMEOUT,
                )
                return (
                    proc.returncode,
                    proc.stdout.decode("utf-8", errors="replace"),
                    proc.stderr.decode("utf-8", errors="replace"),
                )
            except subprocess.TimeoutExpired:
                return -1, "", ""
            except Exception as exc:
                return -2, "", str(exc)

        loop = asyncio.get_running_loop()
        rc, stdout_text, stderr_text = await loop.run_in_executor(None, _run_sync)

        # Read JSON output file regardless of return code (amass exits non-zero on warnings)
        records: list[dict] = []
        try:
            out = Path(out_path)
            if out.exists():
                records = _parse_json_output(out.read_text(encoding="utf-8", errors="replace"))
                out.unlink(missing_ok=True)
        except Exception:
            pass

        if rc == -1:
            return ToolResult(source="amass", query=target, success=False,
                              errors=[f"Amass timed out after {_TIMEOUT}s"])
        if rc == -2:
            return ToolResult(source="amass", query=target, success=False,
                              errors=[stderr_text or "Amass subprocess error"])

        if not records:
            # Try parsing stdout directly (some versions write there instead)
            records = _parse_json_output(stdout_text)

        if not records:
            return ToolResult(
                source="amass", query=target, success=True, hits=[],
                metadata={"note": "Amass found no results.", "stderr": stderr_text[:200]},
            )

        if target_type == "domain":
            hits = [_make_subdomain_hit(r, target) for r in records[:max_results]]
        else:
            hits = [_make_asn_hit(r, target) for r in records[:max_results]]

        return ToolResult(
            source="amass",
            query=target,
            success=True,
            hits=hits,
            metadata={"total_records": len(records)},
        )
