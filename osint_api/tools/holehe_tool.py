from __future__ import annotations

import asyncio
import re
import shutil
import sys
from pathlib import Path

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,}$")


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


class HoleheTool(BaseTool):
    info = ToolInfo(
        name="holehe",
        description="Runs the Holehe CLI if installed to check email account presence.",
        supported_target_types=["email", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "query", max_results: int = 5, **kwargs) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        if not _EMAIL_RE.match(target):
            result.success = False
            result.errors.append(f"Invalid email format: {target!r}")
            return result
        holehe_bin = _find_holehe()
        if not holehe_bin:
            result.success = False
            result.errors.append("Holehe CLI is not installed or not on PATH.")
            return result
        try:
            proc = await asyncio.create_subprocess_exec(
                holehe_bin, target,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60.0)
            except asyncio.TimeoutError:
                proc.kill()
                result.success = False
                result.errors.append("Holehe timed out after 60s.")
                return result
            text = stdout.decode(errors="ignore")
            if proc.returncode not in (0, 1):
                result.success = False
                result.errors.append(stderr.decode(errors="ignore") or f"Exit code {proc.returncode}")
                return result
            # Holehe output codes:
            #   [+] = account confirmed found
            #   [-] = account not found
            #   [x] = rate limited / could not determine (unreliable — skip)
            found_lines = []
            for ln in text.splitlines():
                ln = ln.strip()
                if not ln.startswith("[+]"):
                    continue
                service_part = ln[4:].strip()
                # Skip the legend line "[+] Email used, [-] Email not used, ..."
                if "Email used" in service_part or "Email not used" in service_part:
                    continue
                # Must look like a domain (has a dot, no spaces)
                if "." not in service_part or " " in service_part:
                    continue
                found_lines.append(ln)

            for ln in found_lines[:max_results]:
                service = ln[4:].strip() if len(ln) > 4 else ln
                result.hits.append(EvidenceHit(
                    entity=target,
                    entity_type="email",
                    title=f"Account found: {service}",
                    summary=f"Email {target} is registered on {service}",
                    confidence=0.75,
                ))
            if not result.hits:
                result.metadata = {"note": "Holehe found no registered accounts for this email."}
        except Exception as e:
            result.success = False
            result.errors.append(str(e))
        return result
