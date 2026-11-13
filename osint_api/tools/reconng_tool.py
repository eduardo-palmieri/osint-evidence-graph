"""
Recon-ng tool — subprocess wrapper for the Recon-ng framework.

Recon-ng has no REST API; it is driven via resource scripts and its SQLite
database.  This tool:
  1. Writes a temporary resource script (.rc file)
  2. Launches recon-ng in headless mode (-r <script>)
  3. Reads results from the workspace SQLite database
  4. Returns structured EvidenceHit objects

Requirements:
  pip install recon-ng          # or: git clone https://github.com/lanmaster53/recon-ng
  recon-ng must be on PATH (or OSINT_RECONNG_PATH set in .env)

Supported modules (driven by target_type):
  domain   → recon/domains-hosts/brute_hosts, recon/domains-contacts/pgp_search
  ip       → recon/hosts-ports/shodan_ip, recon/hosts-hosts/reverse_resolve
  person   → recon/profiles-contacts/dev_diver, recon/contacts-contacts/unmangle
  username → recon/profiles-profiles/namechk
  email    → recon/contacts-credentials/hibp_breach
  query    → recon/companies-contacts/linkedin_auth (requires linkedin module)
"""
from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = 120  # seconds — recon-ng modules can be slow


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Maps target_type → list of (module_path, seed_table, seed_column)
_MODULE_MAP: dict[str, list[tuple[str, str, str]]] = {
    "domain": [
        ("recon/domains-hosts/brute_hosts",         "domains",  "domain"),
        ("recon/domains-contacts/pgp_search",        "domains",  "domain"),
        ("recon/domains-hosts/certificate_transparency", "domains", "domain"),
    ],
    "ip": [
        ("recon/hosts-hosts/reverse_resolve",        "hosts",    "ip_address"),
        ("recon/hosts-ports/binaryedge",             "hosts",    "ip_address"),
    ],
    "person": [
        ("recon/contacts-contacts/unmangle",         "contacts", "first_name"),
    ],
    "username": [
        ("recon/profiles-profiles/namechk",          "profiles", "username"),
    ],
    "email": [
        ("recon/contacts-credentials/hibp_breach",   "contacts", "email"),
    ],
    "query": [
        ("recon/companies-multi/github_dorks",       "companies","company"),
    ],
}

# Result tables to harvest after modules run
_RESULT_TABLES = ["hosts", "contacts", "credentials", "profiles", "locations", "ports", "vulnerabilities"]


def _find_reconng() -> str | None:
    """Find recon-ng on PATH, via env override, or common clone locations."""
    override = os.environ.get("OSINT_RECONNG_PATH")
    if override and Path(override).exists():
        return override

    # Common locations after: git clone https://github.com/lanmaster53/recon-ng.git
    common = [
        Path.home() / "recon-ng" / "recon-ng",
        Path("C:/recon-ng/recon-ng"),
        Path("C:/tools/recon-ng/recon-ng"),
        Path.home() / "tools" / "recon-ng" / "recon-ng",
    ]
    for p in common:
        if p.exists():
            return str(p)

    # Try PATH (works if added to system PATH after clone)
    cmd = "where" if os.name == "nt" else "which"
    for candidate in ("recon-ng", "recon-ng.py"):
        result = subprocess.run([cmd, candidate], capture_output=True, text=True)
        if result.returncode == 0:
            return result.stdout.strip().splitlines()[0]

    return None


def _workspace_db(workspace: str) -> Path | None:
    """Locate the SQLite database for a recon-ng workspace."""
    candidates = [
        Path.home() / ".recon-ng" / "workspaces" / workspace / "data.db",
        Path.home() / ".recon-ng" / "workspaces" / workspace / (workspace + ".db"),
    ]
    for c in candidates:
        if c.exists():
            return c
    # search under .recon-ng
    base = Path.home() / ".recon-ng" / "workspaces" / workspace
    if base.exists():
        dbs = list(base.glob("*.db"))
        if dbs:
            return dbs[0]
    return None


def _build_resource_script(
    workspace: str,
    target: str,
    target_type: str,
    modules: list[tuple[str, str, str]],
) -> str:
    # recon-ng 5.x uses "workspaces create" (not "select")
    lines: list[str] = [
        f"workspaces create {workspace}",
    ]

    # Seed the target into the DB once before loading modules
    if target_type == "domain":
        lines.append(f"db insert domains domain={target}")
    elif target_type == "ip":
        lines.append(f"db insert hosts ip_address={target}")
    elif target_type == "email":
        lines.append(f"db insert contacts email={target}")
    elif target_type == "username":
        lines.append(f"db insert profiles username={target}")
    elif target_type == "person":
        parts = target.split()
        first = parts[0] if parts else target
        last = parts[-1] if len(parts) > 1 else ""
        lines.append(f"db insert contacts first_name={first} last_name={last}")
    elif target_type == "query":
        lines.append(f"db insert companies company={target}")

    for module, _seed_table, _seed_col in modules:
        lines += [
            f"marketplace install {module}",  # no-op if already installed
            f"modules load {module}",
            "run",
        ]

    lines.append("exit")
    # Write as plain ASCII-compatible UTF-8 (no BOM)
    return "\n".join(lines)


def _harvest_db(db_path: Path, max_results: int) -> list[dict[str, Any]]:
    """Read all result tables from the workspace SQLite DB."""
    hits: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        for table in _RESULT_TABLES:
            try:
                cur.execute(f"SELECT * FROM {table} LIMIT ?", (max_results,))
                rows = cur.fetchall()
                for row in rows:
                    d = dict(row)
                    d["_table"] = table
                    hits.append(d)
            except sqlite3.OperationalError:
                pass
        conn.close()
    except Exception:
        pass
    return hits


def _make_hit(row: dict[str, Any], target: str) -> EvidenceHit:
    table = row.get("_table", "unknown")
    entity = (
        row.get("host") or row.get("ip_address") or row.get("email") or
        row.get("username") or row.get("domain") or target
    )
    parts: list[str] = []
    for k, v in row.items():
        if k.startswith("_") or v is None or v == "":
            continue
        parts.append(f"{k}: {v}")
    summary = f"Recon-ng [{table}] — " + "; ".join(parts[:6])

    return EvidenceHit(
        entity=str(entity),
        entity_type=table,
        title=f"{table}: {entity}",
        summary=summary[:400],
        confidence=0.65,
        source_url=None,
        timestamp=_utc_now(),
        raw=row,
    )


class ReconNGTool(BaseTool):
    info = ToolInfo(
        name="reconng",
        description=(
            "Runs Recon-ng modules for automated reconnaissance. "
            "Supports domain enumeration, host discovery, contact/credential lookup, "
            "and username profiling. Requires recon-ng installed locally."
        ),
        supported_target_types=["domain", "ip", "email", "username", "person", "query"],
        requires_api_key=False,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        binary = _find_reconng()
        if not binary:
            return ToolResult(
                source="reconng", query=target, success=False,
                errors=["recon-ng not found. Install with: pip install recon-ng  "
                        "or set OSINT_RECONNG_PATH in .env"],
            )

        modules = _MODULE_MAP.get(target_type, _MODULE_MAP["query"])
        workspace = f"osint_{target_type}_{target[:20].replace(' ', '_').replace('.', '_')}"
        script = _build_resource_script(workspace, target, target_type, modules)

        # Use user home dir to avoid WinError 5 on system temp paths.
        # Write UTF-8 without BOM — recon-ng chokes on the BOM character.
        import uuid
        rc_path = str(Path.home() / f".osint_reconng_{uuid.uuid4().hex[:8]}.rc")
        with open(rc_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(script)

        import sys
        python_exe = sys.executable

        def _run_sync() -> tuple[int, str, str]:
            try:
                proc = subprocess.run(
                    [python_exe, binary, "-r", rc_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=_TIMEOUT,
                )
                return proc.returncode, proc.stdout.decode("utf-8", errors="replace"), \
                       proc.stderr.decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                return -1, "", ""
            except Exception as exc:
                return -2, "", str(exc)
            finally:
                try:
                    os.unlink(rc_path)
                except OSError:
                    pass

        loop = asyncio.get_running_loop()
        rc, stdout_text, stderr_text = await loop.run_in_executor(None, _run_sync)

        if rc == -1:
            return ToolResult(source="reconng", query=target, success=False,
                              errors=[f"Recon-ng timed out after {_TIMEOUT}s"])
        if rc == -2:
            return ToolResult(source="reconng", query=target, success=False,
                              errors=[stderr_text or "Recon-ng subprocess error"])

        db_path = _workspace_db(workspace)
        if not db_path:
            return ToolResult(
                source="reconng", query=target, success=False,
                errors=[f"Workspace DB not found. stdout[-300:]: {stdout_text[-300:]!r} stderr: {stderr_text[:200]!r}"],
            )

        rows = _harvest_db(db_path, max_results)
        if not rows:
            return ToolResult(
                source="reconng", query=target, success=True, hits=[],
                metadata={"workspace": workspace, "modules_run": len(modules)},
            )

        hits = [_make_hit(r, target) for r in rows[:max_results]]
        return ToolResult(
            source="reconng",
            query=target,
            success=True,
            hits=hits,
            metadata={"workspace": workspace, "modules_run": len(modules), "total_rows": len(rows)},
        )
