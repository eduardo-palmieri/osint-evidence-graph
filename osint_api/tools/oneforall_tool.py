"""
OneForAll — comprehensive subdomain enumeration tool.
10.1k stars — combines CT logs, DNS datasets, search engines, brute-force, and takeover checks.

Install:
  git clone https://github.com/shmilylty/OneForAll.git C:/tools/OneForAll
  cd C:/tools/OneForAll && pip install -r requirements.txt
  or set OSINT_ONEFORALL_PATH in .env to the full path of oneforall.py
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = 300  # seconds — OneForAll is thorough and slow


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _find_oneforall() -> str | None:
    override = os.environ.get("OSINT_ONEFORALL_PATH")
    if override and Path(override).exists():
        return override

    common = [
        Path("C:/tools/OneForAll/oneforall.py"),
        Path.home() / "OneForAll" / "oneforall.py",
        Path.home() / "tools" / "OneForAll" / "oneforall.py",
        Path("C:/OneForAll/oneforall.py"),
    ]
    for p in common:
        if p.exists():
            return str(p)
    return None


def _parse_output(path: Path) -> list[dict]:
    """Parse OneForAll JSON or CSV output file."""
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return []

    # Try JSON first
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return list(data.values()) if data else []
    except json.JSONDecodeError:
        pass

    # Fall back to CSV
    try:
        reader = csv.DictReader(io.StringIO(text))
        return list(reader)
    except Exception:
        pass

    return []


def _make_hit(rec: dict, target: str) -> EvidenceHit:
    subdomain  = rec.get("subdomain") or rec.get("host") or rec.get("name", "")
    ip         = rec.get("ip", "") or rec.get("ips", "")
    status     = rec.get("status", "")
    title      = rec.get("title", "")
    takeover   = rec.get("takeover", "")
    source     = rec.get("source", "")
    cdn        = rec.get("cdn", "")

    parts = [f"Subdomain: {subdomain}"]
    if ip:
        parts.append(f"IP: {ip}")
    if status:
        parts.append(f"HTTP status: {status}")
    if title:
        parts.append(f"Title: {title[:80]}")
    if takeover:
        parts.append(f"Takeover risk: {takeover}")
    if cdn:
        parts.append(f"CDN: {cdn}")
    if source:
        parts.append(f"Source: {source}")

    confidence = 0.85
    if takeover and str(takeover).lower() not in ("", "false", "no", "none"):
        confidence = 0.92  # takeover finding is high value

    return EvidenceHit(
        entity=subdomain or target,
        entity_type="subdomain",
        title=f"Subdomain: {subdomain}",
        summary=". ".join(parts),
        confidence=confidence,
        source_url=None,
        timestamp=_utc_now(),
        raw=rec,
    )


class OneForAllTool(BaseTool):
    info = ToolInfo(
        name="oneforall",
        description=(
            "OneForAll — comprehensive subdomain enumeration: CT logs, DNS datasets, "
            "search engines, brute-force, HTTP validation, and takeover checks. "
            "Requires oneforall.py installed or OSINT_ONEFORALL_PATH set in .env."
        ),
        supported_target_types=["domain"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "domain",
        max_results: int = 50,
        **kwargs: Any,
    ) -> ToolResult:
        script = _find_oneforall()
        if not script:
            return ToolResult(
                source="oneforall", query=target, success=False,
                errors=["oneforall.py not found. Clone from https://github.com/shmilylty/OneForAll "
                        "or set OSINT_ONEFORALL_PATH in .env"],
            )

        out_path = str(Path.home() / f".osint_oneforall_{uuid.uuid4().hex[:8]}.json")

        cmd = [
            sys.executable, script,
            "--target", target,
            "--fmt", "json",
            "--path", out_path,
            "--valid", "False",   # include unvalidated subdomains too
            "--brute", "False",   # passive only — brute adds too much time
            "run",
        ]

        def _run_sync() -> tuple[int, str, str]:
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=_TIMEOUT,
                    cwd=str(Path(script).parent),  # OneForAll expects to run from its own dir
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
            finally:
                try:
                    Path(out_path).unlink(missing_ok=True)
                except OSError:
                    pass

        loop = asyncio.get_running_loop()
        rc, stdout_text, stderr_text = await loop.run_in_executor(None, _run_sync)

        # OneForAll writes results to its own results/ folder inside its directory
        # Try the explicit path first, then fall back to default results location
        records: list[dict] = []
        out = Path(out_path)
        if out.exists():
            records = _parse_output(out)
            try:
                out.unlink(missing_ok=True)
            except OSError:
                pass

        if not records:
            # Try default results location: <oneforall_dir>/results/<domain>.json
            default_out = Path(script).parent / "results" / f"{target}.json"
            if default_out.exists():
                records = _parse_output(default_out)

        if rc == -1:
            return ToolResult(source="oneforall", query=target, success=False,
                              errors=[f"OneForAll timed out after {_TIMEOUT}s"])
        if rc == -2:
            return ToolResult(source="oneforall", query=target, success=False,
                              errors=[stderr_text or "OneForAll subprocess error"])

        if not records:
            return ToolResult(
                source="oneforall", query=target, success=True, hits=[],
                metadata={"note": "OneForAll found no subdomains.", "stderr": stderr_text[:200]},
            )

        hits = [_make_hit(r, target) for r in records[:max_results]]

        takeover_hits = [h for h in hits
                         if h.raw.get("takeover") and
                         str(h.raw["takeover"]).lower() not in ("", "false", "no", "none")]

        return ToolResult(
            source="oneforall",
            query=target,
            success=True,
            hits=hits,
            metadata={
                "total_subdomains": len(records),
                "takeover_risks": len(takeover_hits),
            },
        )
