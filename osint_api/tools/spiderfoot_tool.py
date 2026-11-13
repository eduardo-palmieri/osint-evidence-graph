"""
SpiderFoot tool — REST API wrapper for the SpiderFoot OSINT automation platform.

SpiderFoot (open-source) exposes a REST API when run with: spiderfoot -l 127.0.0.1:5001
SpiderFoot HX (commercial) uses the same API structure at https://app.spiderfoot.net

Setup (open-source):
  pip install spiderfoot
  spiderfoot -l 127.0.0.1:5001    # starts the web UI + REST API

API endpoints used:
  POST /startscan          — start a new scan
  GET  /scaneventresults/{scanId}/ALL  — poll for results
  GET  /scanlist           — list all scans (to find scan by name)
  GET  /stopscan/{scanId}  — stop a running scan

Set in .env:
  OSINT_SPIDERFOOT_URL=http://127.0.0.1:5001    # local instance
  OSINT_SPIDERFOOT_API_KEY=<key>                # HX only; leave empty for local
"""
from __future__ import annotations

import asyncio
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
_POLL_INTERVAL = 5   # seconds between status polls
_MAX_POLLS = 24      # max 2 minutes of polling

# SpiderFoot auto-launch config
_SF_VENV   = Path(r"C:\Users\OSINTLLM\spiderfoot-venv")
_SF_SCRIPT = Path(r"C:\Users\OSINTLLM\spiderfoot\sf.py")
_SF_LISTEN = "127.0.0.1:5001"
_SF_STARTUP_WAIT = 12   # seconds to wait after launching before first connectivity check
_SF_STARTUP_RETRIES = 6 # connectivity check attempts after launch


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# SpiderFoot scan type codes per target type
_SCAN_TYPES: dict[str, str] = {
    "domain":   "INTERNET_NAME",
    "ip":       "IP_ADDRESS",
    "email":    "EMAILADDR",
    "username": "USERNAME",
    "person":   "HUMAN_NAME",
    "org":      "COMPANY_NAME",
    "query":    "INTERNET_NAME",
}

# Event types to extract from results (maps SF event type → our entity_type)
_WANTED_EVENTS = {
    "EMAILADDR":            "email",
    "IP_ADDRESS":           "ip",
    "INTERNET_NAME":        "hostname",
    "SOCIAL_MEDIA":         "social_profile",
    "PHONE_NUMBER":         "phone",
    "USERNAME":             "username",
    "GEOINFO":              "geolocation",
    "COMPANY_NAME":         "organization",
    "MALICIOUS_IPADDR":     "threat_ip",
    "MALICIOUS_INTERNET_NAME": "threat_domain",
    "VULNERABILITY_CVE_CRITICAL": "cve",
    "VULNERABILITY_CVE_HIGH": "cve",
    "LEAKSITE_CONTENT":     "leak",
    "DARKNET_MENTION_URL":  "darknet",
    "THREAT_INTEL":         "threat_intel",
    "BGP_AS_MEMBER":        "asn",
    "CERTIFICATE_ISSUED":   "certificate",
}


def _make_hit(event: dict[str, Any], target: str) -> EvidenceHit:
    event_type = event.get("type", "UNKNOWN")
    data = event.get("data", "") or ""
    module = event.get("module", "spiderfoot")
    source_data = event.get("source_data", "") or ""

    entity_type = _WANTED_EVENTS.get(event_type, event_type.lower())
    summary = f"[{event_type}] {data[:300]}"
    if source_data and source_data != data:
        summary += f" (via {source_data[:80]})"

    confidence = 0.7
    if "MALICIOUS" in event_type or "DARKNET" in event_type:
        confidence = 0.85
    elif "VULNERABILITY" in event_type:
        confidence = 0.90

    return EvidenceHit(
        entity=data[:200] or target,
        entity_type=entity_type,
        title=f"{event_type}: {data[:60]}",
        summary=summary,
        confidence=confidence,
        source_url=None,
        timestamp=_utc_now(),
        raw=event,
    )


class SpiderFootTool(BaseTool):
    info = ToolInfo(
        name="spiderfoot",
        description=(
            "Runs an automated SpiderFoot reconnaissance scan against a target. "
            "Discovers emails, hostnames, IPs, social profiles, leaks, dark web mentions, "
            "CVEs, and threat intelligence. Requires a running SpiderFoot instance "
            "(local: spiderfoot -l 127.0.0.1:5001) or SpiderFoot HX API key."
        ),
        supported_target_types=["domain", "ip", "email", "username", "person", "org", "query"],
        requires_api_key=False,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    def _base_url(self) -> str:
        return getattr(self.settings, "spiderfoot_url", None) or "http://127.0.0.1:5001"

    def _api_key(self) -> str | None:
        return getattr(self.settings, "spiderfoot_api_key", None)

    def _headers(self) -> dict[str, str]:
        h: dict[str, str] = {"Accept": "application/json"}
        key = self._api_key()
        if key:
            h["Authorization"] = f"Bearer {key}"
        return h

    @staticmethod
    def _port_listening(host: str, port: int) -> bool:
        """Return True if something is already bound to host:port.

        Uses a bind-attempt rather than an outgoing connection so this works
        even when the system's ephemeral port pool is exhausted (TIME_WAIT).
        """
        import socket as _socket
        try:
            s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            s.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            s.bind((host, port))
            s.close()
            return False  # bound → nothing listening there
        except OSError:
            return True   # bind refused → something is already listening

    async def _ensure_running(self) -> str | None:
        """Check if SF is up; if not, auto-launch it. Returns error string or None."""
        base = self._base_url()
        host, port_str = _SF_LISTEN.split(":")
        port = int(port_str)

        # Fast non-connection check: is the port already occupied?
        if self._port_listening(host, port):
            # Port is in use — SF (or something) is listening. Verify HTTP works.
            try:
                async with httpx.AsyncClient(timeout=httpx.Timeout(5.0)) as c:
                    r = await c.get(f"{base}/scanlist", headers=self._headers())
                    if r.status_code in (200, 404):
                        return None  # already running and healthy
            except Exception:
                pass
            # Port occupied but not answering HTTP → stale process, fall through

        # Resolve the Python executable in the SF venv
        if sys.platform == "win32":
            sf_python = _SF_VENV / "Scripts" / "python.exe"
        else:
            sf_python = _SF_VENV / "bin" / "python"

        if not sf_python.exists():
            return (
                f"SpiderFoot venv not found at {_SF_VENV}. "
                "Run: pip install spiderfoot  inside the venv, or start it manually."
            )
        if not _SF_SCRIPT.exists():
            return (
                f"SpiderFoot sf.py not found at {_SF_SCRIPT}. "
                "Clone spiderfoot into C:\\Users\\OSINTLLM\\spiderfoot first."
            )

        # Checkpoint the SQLite WAL before launching.
        # A large WAL (e.g. 3 GB from previous scans) causes SF to crash on startup
        # because SpiderFootDb(init=True) times out trying to recover it.
        _db_path = Path.home() / ".spiderfoot" / "spiderfoot.db"
        _wal_path = Path(_db_path.as_posix() + "-wal")
        if _wal_path.exists() and _wal_path.stat().st_size > 50 * 1024 * 1024:  # >50 MB
            try:
                import sqlite3 as _sqlite3
                _conn = _sqlite3.connect(str(_db_path), timeout=10)
                _conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                _conn.close()
            except Exception:
                pass  # best-effort; SF may still start if WAL is readable

        log_path = Path.home() / ".spiderfoot" / "autolaunch.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(log_path, "a") as log_fh:
                subprocess.Popen(
                    [str(sf_python), str(_SF_SCRIPT), "-l", _SF_LISTEN],
                    stdout=log_fh,
                    stderr=log_fh,
                    cwd=str(_SF_SCRIPT.parent),
                    creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
                )
        except Exception as exc:
            return f"Failed to auto-launch SpiderFoot: {exc}"

        # Wait for port to appear using bind-test (no TCP connections needed)
        for attempt in range(_SF_STARTUP_WAIT + _SF_STARTUP_RETRIES * 3):
            await asyncio.sleep(1)
            if self._port_listening(host, port):
                # Port is now occupied — give SF 2 more seconds to finish HTTP init
                await asyncio.sleep(2)
                return None  # success
        return (
            f"SpiderFoot launched but did not bind port {port} within "
            f"{_SF_STARTUP_WAIT + _SF_STARTUP_RETRIES * 3}s. "
            "Check ~/.spiderfoot/autolaunch.log for errors."
        )

    async def _start_scan(
        self, client: httpx.AsyncClient, scan_name: str, target: str, target_type: str
    ) -> tuple[str | None, str]:
        """Returns (scan_id, error_detail). scan_id is None on failure.

        SpiderFoot /startscan params (sfwebui.py):
          scanname, scantarget, modulelist, typelist, usecase
        SF auto-detects target type from scantarget — do NOT pass typetarget.
        Response with Accept: application/json → ["SUCCESS", scanId] or ["ERROR", msg]
        """
        try:
            resp = await client.post(
                f"{self._base_url()}/startscan",
                headers=self._headers(),
                data={
                    "scanname":   scan_name,
                    "scantarget": target,
                    "modulelist": "",
                    "typelist":   "",
                    "usecase":    "Investigate",
                },
            )
        except Exception as exc:
            return None, str(exc)

        body = resp.text.strip()
        if resp.status_code not in (200, 201, 204):
            return None, f"HTTP {resp.status_code}: {body[:300]}"

        # Response: ["SUCCESS", scanId]  or  ["ERROR", "message"]
        try:
            data = resp.json()
            if isinstance(data, list) and len(data) == 2:
                status, payload = data[0], data[1]
                if str(status).upper() == "SUCCESS":
                    return str(payload), ""
                return None, f"SpiderFoot error: {payload}"
            if isinstance(data, dict):
                sid = data.get("id") or data.get("scanId") or data.get("scan_id")
                return (sid, "") if sid else (None, f"JSON missing id: {body[:200]}")
        except Exception:
            pass

        # Plain-text fallback (some older SF versions)
        text = body.strip('"')
        if text and len(text) >= 8 and " " not in text and "<" not in text:
            return text, ""

        return None, f"Unexpected response: {body[:300]}"

    async def _get_scan_id_by_name(
        self, client: httpx.AsyncClient, scan_name: str
    ) -> str | None:
        # /scanlist returns list-of-lists: [scanId, scanName, target, created, ...]
        resp = await client.get(f"{self._base_url()}/scanlist", headers=self._headers())
        if resp.status_code != 200:
            return None
        try:
            scans = resp.json()
            for s in scans:
                if isinstance(s, list) and len(s) >= 2:
                    if s[1] == scan_name:
                        return str(s[0])
                elif isinstance(s, dict):
                    if s.get("name") == scan_name or s.get("scanname") == scan_name:
                        return str(s.get("id") or s.get("scanId") or "")
        except Exception:
            pass
        return None

    async def _poll_results(
        self, client: httpx.AsyncClient, scan_id: str, max_results: int
    ) -> list[dict[str, Any]]:
        # sfwebui.py /scanstatus returns list: [id, name, created, started, ended, STATUS, riskmatrix]
        # status is at index 5; URL uses ?id= query param, not path segment
        for _ in range(_MAX_POLLS):
            await asyncio.sleep(_POLL_INTERVAL)
            try:
                status_resp = await client.get(
                    f"{self._base_url()}/scanstatus",
                    headers=self._headers(),
                    params={"id": scan_id},
                )
                if status_resp.status_code == 200:
                    data = status_resp.json()
                    if isinstance(data, list) and len(data) > 5:
                        status = str(data[5]).upper()
                    elif isinstance(data, dict):
                        status = (data.get("status") or "").upper()
                    else:
                        status = ""
                    if status in ("FINISHED", "ABORTED", "ERROR-FAILED"):
                        break
            except Exception:
                pass

        # Fetch results — URL uses ?id= query param
        # /scaneventresults returns list-of-lists with this layout (from sfwebui.py):
        #   [0]=lastseen, [1]=data, [2]=source_data, [3]=module, [4]=confidence,
        #   [5]=visibility, [6]=risk, [7]=hash, [8]=fp, [9]=parent_fp, [10]=event_type
        results_resp = await client.get(
            f"{self._base_url()}/scaneventresults",
            headers=self._headers(),
            params={"id": scan_id},
        )
        if results_resp.status_code != 200:
            return []
        try:
            rows = results_resp.json()
            if not isinstance(rows, list):
                rows = rows.get("results", rows.get("data", []))

            normalized: list[dict] = []
            for row in rows[:max_results * 3]:
                if isinstance(row, dict):
                    normalized.append(row)
                elif isinstance(row, list) and len(row) >= 4:
                    normalized.append({
                        "generated":   row[0] if len(row) > 0 else "",
                        "data":        row[1] if len(row) > 1 else "",
                        "source_data": row[2] if len(row) > 2 else "",
                        "module":      row[3] if len(row) > 3 else "",
                        "type":        row[10] if len(row) > 10 else "",
                    })
            return normalized
        except Exception:
            return []

    async def run(
        self,
        target: str,
        target_type: str = "domain",
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        # SpiderFoot only accepts structured targets — it cannot scan a bare person name.
        # For person/org, skip gracefully rather than passing a name that SF rejects.
        if target_type in ("person", "org", "query"):
            return ToolResult(
                source="spiderfoot", query=target, success=True,
                hits=[],
                metadata={"note": (
                    "SpiderFoot skipped: target type must be domain, IP, email, or username. "
                    "Re-run with a domain, IP, or email associated with this target."
                )},
            )

        # Auto-launch SpiderFoot if not already running
        launch_err = await self._ensure_running()
        if launch_err:
            return ToolResult(
                source="spiderfoot", query=target, success=False,
                errors=[launch_err],
            )

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:

            scan_name = f"osint_{target[:30].replace(' ', '_')}"

            # Try to start a scan
            try:
                scan_id, start_err = await self._start_scan(client, scan_name, target, target_type)
                if not scan_id:
                    scan_id = await self._get_scan_id_by_name(client, scan_name)
                if not scan_id:
                    return ToolResult(
                        source="spiderfoot", query=target, success=False,
                        errors=[f"Failed to start SpiderFoot scan. Response: {start_err}"],
                    )
            except Exception as exc:
                return ToolResult(
                    source="spiderfoot", query=target, success=False,
                    errors=[f"SpiderFoot scan start error: {exc}"],
                )

            # Poll for completion
            try:
                events = await self._poll_results(client, scan_id, max_results)
            except Exception as exc:
                return ToolResult(
                    source="spiderfoot", query=target, success=False,
                    errors=[f"SpiderFoot polling error: {exc}"],
                )

        # Filter to wanted event types only — never fall back to raw HTML/web content
        _SKIP_TYPES = {
            "TARGET_WEB_CONTENT", "RAW_RIR_DATA", "RAW_DNS_RECORDS",
            "HTTP_CODE", "WEBSERVER_BANNER", "WEBSERVER_HTTPHEADERS",
            "CONTENT_TYPE", "LINKED_URL_INTERNAL", "LINKED_URL_EXTERNAL",
        }
        wanted = [
            e for e in events
            if e.get("type") in _WANTED_EVENTS and e.get("type") not in _SKIP_TYPES
        ]

        hits = [_make_hit(e, target) for e in wanted[:max_results]]
        return ToolResult(
            source="spiderfoot",
            query=target,
            success=True,
            hits=hits,
            metadata={"scan_id": scan_id, "total_events": len(events)},
        )
