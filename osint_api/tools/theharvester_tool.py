from __future__ import annotations

import asyncio
import json
import os
import subprocess
import tempfile
import uuid
from pathlib import Path

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import SubprocessTool

_HARVESTER_EXE = Path(r"C:\Users\OSINTLLM\theharvester-venv\Scripts\theHarvester.exe")
_HARVESTER_PYTHON = _HARVESTER_EXE  # kept for exists() check compatibility

# Sources that work without any API key (passive only)
_FREE_SOURCES = [
    "crtsh", "certspotter", "duckduckgo", "urlscan", "waybackarchive",
    "commoncrawl", "rapiddns", "robtex", "otx", "subdomaincenter",
    "subdomainfinderc99", "sourcegraph", "yahoo", "dnsdumpster",
]

# Sources we have keys for (source names valid in theHarvester 5.0.0)
_KEYED_SOURCES = [
    "censys", "github-code", "hunter", "intelx", "leaklookup", "shodan",
    "virustotal", "shodanInternetDB",
]

_ALL_SOURCES = _FREE_SOURCES + _KEYED_SOURCES


class TheHarvesterTool(SubprocessTool):
    info = ToolInfo(
        name="theharvester",
        description=(
            "theHarvester â€” passive email, subdomain, IP, URL and people harvesting "
            "from 20+ sources including crtsh, Shodan, Hunter, IntelX, VirusTotal, "
            "urlscan, waybackarchive and more."
        ),
        supported_target_types=["domain", "ip", "query", "email"],
        requires_api_key=False,
    )

    async def _run(
        self,
        target: str,
        target_type: str = "domain",
        max_results: int = 50,
        **kwargs,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)

        if not _HARVESTER_EXE.exists():
            result.success = False
            result.errors.append(
                f"theHarvester not found at {_HARVESTER_EXE}. "
                "Create venv and install: pip install theHarvester"
            )
            return result

        # For IP targets run with shodanInternetDB + robtex only
        if target_type == "ip":
            sources = "shodanInternetDB,robtex"
        else:
            sources = ",".join(_ALL_SOURCES)

        harvest_name = f"harvest_{uuid.uuid4().hex}"
        out_dir = tempfile.gettempdir()
        out_base = os.path.join(out_dir, harvest_name)

        try:
            # Run in a thread pool to avoid blocking the event loop
            # theHarvester uses winloop internally which conflicts with asyncio subprocess
            def _run_sync():
                return subprocess.run(
                    [str(_HARVESTER_EXE),
                     "-d", target, "-b", sources,
                     "-l", str(max_results), "-f", harvest_name],
                    capture_output=True, text=True, timeout=180, cwd=out_dir,
                )

            loop = asyncio.get_event_loop()
            proc_result = await loop.run_in_executor(None, _run_sync)
            stdout = proc_result.stdout
            stderr = proc_result.stderr

            # Parse JSON output file (theHarvester writes .json)
            json_path = Path(out_base + ".json")
            if not json_path.exists():
                result.success = False
                diag = (stderr or stdout or "No output file produced.")[:500]
                result.errors.append(diag)
                return result

            emails, subdomains, ips, urls, people = [], [], [], [], []
            try:
                with open(json_path, encoding="utf-8", errors="ignore") as fh:
                    data = json.load(fh)
            except (json.JSONDecodeError, OSError):
                data = {}

            # theHarvester JSON structure: {"emails": [...], "hosts": [...], "ips": [...], ...}
            for email in data.get("emails", []):
                emails.append((email, "theharvester"))
            for host in data.get("hosts", []):
                # hosts can be "hostname:ip" or just "hostname"
                h = host.split(":")[0] if ":" in host else host
                subdomains.append((h, "theharvester"))
            for ip in data.get("ips", []):
                ips.append((ip, "theharvester"))
            for url in data.get("urls", []):
                urls.append((url, "theharvester"))
            for person in data.get("people", []):
                people.append((person, "theharvester"))
            for sub in data.get("subdomains", []):
                subdomains.append((sub, "theharvester"))

            # Emit EvidenceHits
            for email, srcs in emails[:max_results]:
                result.hits.append(EvidenceHit(
                    entity=email,
                    entity_type="email",
                    title=f"Email: {email}",
                    summary=f"Email harvested for {target} via {srcs}",
                    confidence=0.8,
                ))
            for sub, srcs in subdomains[:max_results]:
                result.hits.append(EvidenceHit(
                    entity=sub,
                    entity_type="subdomain",
                    title=f"Subdomain: {sub}",
                    summary=f"Subdomain discovered for {target} via {srcs}",
                    confidence=0.85,
                ))
            for ip, srcs in ips[:max_results]:
                result.hits.append(EvidenceHit(
                    entity=ip,
                    entity_type="ip",
                    title=f"IP: {ip}",
                    summary=f"IP address found for {target} via {srcs}",
                    confidence=0.85,
                ))
            for url, srcs in urls[:20]:
                result.hits.append(EvidenceHit(
                    entity=url,
                    entity_type="url",
                    title=f"URL: {url}",
                    summary=f"URL found for {target} via {srcs}",
                    confidence=0.7,
                ))
            for person, srcs in people[:20]:
                result.hits.append(EvidenceHit(
                    entity=person,
                    entity_type="person",
                    title=f"Person: {person}",
                    summary=f"Person associated with {target} via {srcs}",
                    confidence=0.7,
                ))

            result.metadata = {
                "emails": len(emails),
                "subdomains": len(subdomains),
                "ips": len(ips),
                "urls": len(urls),
                "people": len(people),
                "sources": sources,
            }

            if not result.hits:
                result.metadata["note"] = "theHarvester found no results for this target."

        except Exception as e:
            result.success = False
            result.errors.append(str(e))
        finally:
            # Clean up temp files
            for ext in (".json", ".xml"):
                p = Path(out_base + ext)
                if p.exists():
                    try:
                        p.unlink()
                    except OSError:
                        pass

        return result

