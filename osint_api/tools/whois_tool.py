from __future__ import annotations

import asyncio
import socket
from datetime import datetime, timezone

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool


class WhoisTool(BaseTool):
    info = ToolInfo(
        name="whois",
        description="Basic domain/IP resolution and network facts using Python stdlib.",
        supported_target_types=["domain", "ip", "query"],
        requires_api_key=False,
    )

    async def run(self, target: str, target_type: str = "query", max_results: int = 5, **kwargs) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = datetime.now(timezone.utc).isoformat()

        try:
            if target_type == "ip":
                try:
                    host, aliases, addrs = await asyncio.to_thread(socket.gethostbyaddr, target)
                    result.hits.append(EvidenceHit(
                        entity=target,
                        entity_type="ip",
                        summary=f"Reverse DNS resolved to host {host}.",
                        confidence=0.7,
                        title=host,
                        timestamp=ts,
                        raw={"host": host, "aliases": aliases, "addresses": addrs},
                    ))
                except Exception as e:
                    result.errors.append(f"Reverse lookup failed: {e}")
            else:
                ip = await asyncio.to_thread(socket.gethostbyname, target)
                result.hits.append(EvidenceHit(
                    entity=target,
                    entity_type="domain",
                    summary=f"Resolved domain to {ip}.",
                    confidence=0.7,
                    title=target,
                    timestamp=ts,
                    raw={"resolved_ip": ip},
                ))
        except Exception as e:
            result.success = False
            result.errors.append(str(e))

        return result
