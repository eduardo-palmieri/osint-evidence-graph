"""
FaceCheck.id — reverse face search engine.
Upload a face image and find matching profiles across the web.
API token required. TESTING_MODE=True (default) is free — scans 100k faces,
no credits consumed, results are not meaningful. Set testing_mode=False in kwargs
(and buy credits) for production searches against the full database.
https://facecheck.id

Target format: local file path (e.g. C:/images/face.jpg)
               or a public image URL (https://...)
"""
from __future__ import annotations

import asyncio
import base64
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE       = "https://facecheck.id"
_TIMEOUT    = httpx.Timeout(30.0, connect=10.0)
_POLL_MAX   = 20       # maximum polling attempts
_POLL_SLEEP = 3.0      # seconds between polls
_HEADERS    = {
    "User-Agent": "OSINT-Research-Tool/1.0",
    "Accept":     "application/json",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class FaceCheckTool(BaseTool):
    info = ToolInfo(
        name="facecheck",
        description=(
            "FaceCheck.id — reverse face search. Upload a face image and find matching "
            "social media profiles, news articles, and websites. "
            "Target = local image path or public image URL. "
            "Free tier at facecheck.id. Requires OSINT_FACECHECK_API_TOKEN."
        ),
        supported_target_types=["query"],   # target = image path or URL
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 10,
        testing_mode: bool = True,   # True = free, no credits, limited DB
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        token = self.settings.facecheck_api_token
        if not token:
            result.success = False
            result.errors.append(
                "OSINT_FACECHECK_API_TOKEN not set. "
                "Register free at https://facecheck.id and get your token."
            )
            return result

        auth_headers = {**_HEADERS, "Authorization": f"Bearer {token}"}
        result.metadata = {"testing_mode": testing_mode}

        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, headers=auth_headers) as client:
                # Step 1: Upload image
                if target.startswith("http://") or target.startswith("https://"):
                    # Fetch remote image first
                    img_resp = await client.get(target)
                    img_resp.raise_for_status()
                    img_bytes = img_resp.content
                    fname = "image.jpg"
                else:
                    p = Path(target)
                    if not p.exists():
                        result.success = False
                        result.errors.append(f"Image file not found: {target}")
                        return result
                    img_bytes = p.read_bytes()
                    fname = p.name

                upload_resp = await client.post(
                    f"{_BASE}/api/upload_pic",
                    files={"pic": (fname, img_bytes, "image/jpeg")},
                    data={"testing_mode": "1" if testing_mode else "0"},
                )
                upload_resp.raise_for_status()
                upload_data = upload_resp.json()

                search_id = upload_data.get("id_search")
                if not search_id:
                    result.success = False
                    result.errors.append(f"FaceCheck upload failed: {upload_data}")
                    return result

                # Step 2: Poll for results
                matches: list[dict] = []
                for _ in range(_POLL_MAX):
                    await asyncio.sleep(_POLL_SLEEP)
                    poll_resp = await client.post(
                        f"{_BASE}/api/search",
                        json={"id_search": search_id, "with_progress": True,
                              "testing_mode": testing_mode},
                    )
                    poll_resp.raise_for_status()
                    poll_data = poll_resp.json()

                    output = poll_data.get("output") or {}
                    items  = output.get("items") or []
                    if items:
                        matches = items
                        break

                    progress = poll_data.get("progress", 0)
                    if progress >= 100:
                        break

        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"FaceCheck HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"FaceCheck error: {exc}")
            return result

        if not matches:
            result.metadata = {"note": "No face matches found on FaceCheck.id.", "image": target}
            return result

        for m in matches[:max_results]:
            url     = m.get("url") or m.get("index_url") or ""
            score   = m.get("score", 0)
            tag     = m.get("tag") or ""
            base64_thumb = m.get("base64") or ""

            parts = []
            if score:
                parts.append(f"Match score: {score}%")
            if tag:
                parts.append(f"Platform: {tag}")
            if url:
                parts.append(f"URL: {url}")

            result.hits.append(EvidenceHit(
                entity=url or target,
                entity_type="face_match",
                title=f"Face match: {tag or url[:60]}",
                summary=" | ".join(parts) if parts else f"Face match found at {url}",
                confidence=min(0.95, score / 100) if score else 0.70,
                source_url=url,
                timestamp=ts,
                raw={k: v for k, v in m.items() if k != "base64"},
            ))

        result.metadata = {
            "image_queried": target,
            "total_matches": len(matches),
            "search_id":     search_id,
            "testing_mode":  testing_mode,
            "note": "Testing mode — results not meaningful (100k face subset)." if testing_mode else "",
        }
        return result
