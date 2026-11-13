"""
Photon â€” fast web crawler for domain OSINT.
Crawls a target URL and extracts emails, internal/external URLs,
JavaScript files, API keys/secrets, fuzzable endpoints, and files.

Requires Photon cloned at C:\\Users\\OSINTLLM\\photon (or override with
OSINT_PHOTON_PATH in .env).
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import SubprocessTool

_DEFAULT_PHOTON_PATH = Path(r"C:\Users\OSINTLLM\photon\photon.py")


def _photon_script() -> Path | None:
    cfg_path = get_settings().photon_path
    if cfg_path:
        p = Path(cfg_path)
        if p.exists():
            return p
    if _DEFAULT_PHOTON_PATH.exists():
        return _DEFAULT_PHOTON_PATH
    return None


class PhotonTool(SubprocessTool):
    info = ToolInfo(
        name="photon",
        description=(
            "Photon web crawler â€” actively spiders a domain and extracts emails, "
            "internal/external URLs, JS files, API keys/secrets, fuzzable endpoints, "
            "and downloadable files. Active tool (makes HTTP requests to target)."
        ),
        supported_target_types=["domain", "url"],
        requires_api_key=False,
    )

    async def _run(
        self,
        target: str,
        target_type: str = "domain",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)

        photon = _photon_script()
        if not photon:
            result.success = False
            result.errors.append(
                "Photon not found. Clone it: "
                "git clone https://github.com/s0md3v/Photon.git C:\\Users\\OSINTLLM\\photon"
            )
            return result

        # Ensure URL has scheme
        url = target if target.startswith(("http://", "https://")) else f"https://{target}"

        # Crawl depth: shallow by default (level 2), capped to avoid long runs
        level = min(kwargs.get("level", 2), 3)
        threads = 10

        with tempfile.TemporaryDirectory(prefix="photon_") as tmpdir:
            def _run_sync():
                return subprocess.run(
                    [sys.executable, str(photon),
                     "-u", url,
                     "-o", tmpdir,
                     "-l", str(level),
                     "-t", str(threads),
                     "--export", "json",
                     "--timeout", "8"],
                    capture_output=True, text=True, timeout=120,
                    cwd=str(photon.parent),
                )

            loop = asyncio.get_event_loop()
            try:
                proc = await loop.run_in_executor(None, _run_sync)
            except subprocess.TimeoutExpired:
                result.errors.append("Photon timed out after 120s â€” partial results may be unavailable.")
                return result
            except Exception as exc:
                result.success = False
                result.errors.append(f"Photon error: {exc}")
                return result

            # Find output directory (Photon names it after the host)
            from urllib.parse import urlparse
            host = urlparse(url).netloc or target.replace("https://", "").split("/")[0]

            # Try the JSON export first
            json_path = None
            for candidate in [
                Path(tmpdir) / host / "exported.json",
                Path(tmpdir) / "exported.json",
            ]:
                if candidate.exists():
                    json_path = candidate
                    break

            # Fall back: scan for any exported.json under tmpdir
            if not json_path:
                for p in Path(tmpdir).rglob("exported.json"):
                    json_path = p
                    break

            if not json_path:
                # Try reading plain text files
                data = _read_txt_outputs(Path(tmpdir), host)
            else:
                try:
                    with open(json_path, encoding="utf-8", errors="ignore") as fh:
                        raw = json.load(fh)
                    data = {k: list(v) if isinstance(v, (set, list)) else v
                            for k, v in raw.items()}
                except Exception:
                    data = _read_txt_outputs(Path(tmpdir), host)

        if not data:
            result.metadata["note"] = "Photon found no results (site may be unreachable or empty)."
            return result

        site_url = f"https://{host}/"

        # Emails / intel
        intel = data.get("intel", []) or []
        emails = [i for i in intel if "@" in i and "." in i.split("@")[-1]]
        accounts = [i for i in intel if "@" not in i]

        if emails:
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="email",
                title=f"Emails found on {host}",
                summary=f"Emails extracted by Photon crawler: {', '.join(emails[:20])}",
                confidence=0.85,
                source_url=site_url,
            ))

        if accounts:
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="social_profile",
                title=f"Social/account links on {host}",
                summary=f"Accounts/links found: {', '.join(accounts[:20])}",
                confidence=0.75,
                source_url=site_url,
            ))

        # API keys / secrets
        keys = data.get("keys", []) or []
        if keys:
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="credential",
                title=f"Potential API keys/secrets on {host}",
                summary=f"High-entropy strings found in JS/pages: {'; '.join(keys[:10])}",
                confidence=0.6,
                source_url=site_url,
            ))

        # Fuzzable endpoints
        fuzzable = data.get("fuzzable", []) or []
        if fuzzable:
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="endpoint",
                title=f"Fuzzable endpoints on {host}",
                summary=f"{len(fuzzable)} URLs with parameters: {', '.join(fuzzable[:10])}",
                confidence=0.75,
                source_url=site_url,
            ))

        # JS files
        scripts = data.get("scripts", []) or []
        if scripts:
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="asset",
                title=f"JavaScript files on {host}",
                summary=f"{len(scripts)} JS files found: {', '.join(scripts[:10])}",
                confidence=0.8,
                source_url=site_url,
            ))

        # Internal URLs summary
        internal = data.get("internal", []) or []
        external = data.get("external", []) or []
        if internal or external:
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="url",
                title=f"URLs crawled on {host}",
                summary=(
                    f"{len(internal)} internal URLs and {len(external)} external URLs discovered. "
                    f"Sample internal: {', '.join(list(internal)[:5])}"
                ),
                confidence=0.8,
                source_url=site_url,
            ))

        # Subdomains
        subdomains = data.get("subdomains", []) or []
        if subdomains:
            result.hits.append(EvidenceHit(
                entity=target,
                entity_type="subdomain",
                title=f"Subdomains found for {host}",
                summary=f"Subdomains: {', '.join(subdomains[:20])}",
                confidence=0.85,
                source_url=site_url,
            ))

        result.metadata = {
            "emails_found": len(emails),
            "intel_found": len(intel),
            "keys_found": len(keys),
            "fuzzable_found": len(fuzzable),
            "scripts_found": len(scripts),
            "internal_urls": len(internal),
            "external_urls": len(external),
            "subdomains_found": len(subdomains),
        }

        if not result.hits:
            result.metadata["note"] = f"Photon crawled {host} but found no actionable intelligence."

        return result


def _read_txt_outputs(base: Path, host: str) -> dict:
    """Fallback: read Photon's plain-text output files."""
    data: dict = {}
    out_dir = base / host
    if not out_dir.exists():
        # Try any subdirectory
        subdirs = [d for d in base.iterdir() if d.is_dir()]
        out_dir = subdirs[0] if subdirs else base

    file_map = {
        "intel": "intel.txt",
        "internal": "internal.txt",
        "external": "external.txt",
        "scripts": "scripts.txt",
        "fuzzable": "fuzzable.txt",
        "keys": "keys.txt",
        "subdomains": "subdomains.txt",
    }
    for key, fname in file_map.items():
        p = out_dir / fname
        if p.exists():
            lines = [l.strip() for l in p.read_text(errors="ignore").splitlines() if l.strip()]
            if lines:
                data[key] = lines
    return data

