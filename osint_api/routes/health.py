"""
Health check endpoint.

GET /health (also mounted at /v1/health)

Returns status for each component:
  - model: loaded/unloaded, device, dtype, VRAM used/free (if CUDA)
  - rag: type, document count, BM25 index size
  - tools: count of registered tools
  - system: Python version, torch version, CUDA availability

Designed for both human inspection and automated monitoring.
"""
from __future__ import annotations

import platform
import sys
import time

import torch
from fastapi import APIRouter

from osint_api.schemas import ComponentStatus, HealthResponse
from osint_api.services.model_service import get_model_service
from osint_api.services.rag_singleton import get_rag_service
from osint_api.services.tool_registry import ToolRegistry

router = APIRouter(tags=["health"])
_registry = ToolRegistry()

APP_VERSION = "0.3.0"


def _gpu_info() -> dict:
    if not torch.cuda.is_available():
        return {}
    try:
        props = torch.cuda.get_device_properties(0)
        free, total = torch.cuda.mem_get_info(0)
        used = total - free
        return {
            "gpu_name": props.name,
            "vram_total_mb": round(total / 1024 / 1024),
            "vram_used_mb": round(used / 1024 / 1024),
            "vram_free_mb": round(free / 1024 / 1024),
        }
    except Exception:
        return {"gpu_name": "unknown"}


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service health check",
    description=(
        "Returns the status of all components: LLM, RAG, tool registry, and system. "
        "Includes GPU VRAM usage when CUDA is available. "
        "Suitable for load-balancer probes and monitoring dashboards."
    ),
)
async def health() -> HealthResponse:
    t0 = time.perf_counter()
    components: dict[str, ComponentStatus] = {}
    overall = "healthy"

    # ── Model ─────────────────────────────────────────────────────────────────
    try:
        from osint_api.services.model_service import GeminiModelService
        svc = get_model_service()
        if isinstance(svc, GeminiModelService):
            components["model"] = ComponentStatus(
                status="ok",
                detail=f"type=GeminiModelService | model={svc.settings.gemini_model} | providers={[p['name'] for p in svc._providers]}",
            )
        elif svc._loaded:
            gpu = _gpu_info()
            detail_parts = [
                f"loaded=true",
                f"device={svc.device}",
                f"dtype={svc._dtype}",
                f"checkpoint={svc.settings.model_checkpoint}",
            ]
            if gpu:
                detail_parts += [
                    f"vram_used_mb={gpu.get('vram_used_mb', '?')}",
                    f"vram_free_mb={gpu.get('vram_free_mb', '?')}",
                    f"gpu={gpu.get('gpu_name', '?')}",
                ]
            components["model"] = ComponentStatus(
                status="ok",
                detail=" | ".join(detail_parts),
            )
        else:
            components["model"] = ComponentStatus(
                status="unavailable",
                detail="loaded=false — checkpoint not yet loaded or not found",
            )
            overall = "degraded"
    except Exception as exc:
        components["model"] = ComponentStatus(status="unavailable", detail=str(exc))
        overall = "degraded"

    # ── RAG ───────────────────────────────────────────────────────────────────
    try:
        rag = get_rag_service()
        doc_count = rag.document_count()
        rag_type = type(rag).__name__

        # BM25 index size if available
        bm25_size = "n/a"
        try:
            bm25_size = str(len(rag.bm25._docs))
        except AttributeError:
            pass

        components["rag"] = ComponentStatus(
            status="ok",
            detail=f"type={rag_type} | docs={doc_count} | bm25_docs={bm25_size}",
        )
    except Exception as exc:
        components["rag"] = ComponentStatus(status="degraded", detail=str(exc))
        if overall == "healthy":
            overall = "degraded"

    # ── Tools ─────────────────────────────────────────────────────────────────
    try:
        names = _registry.names()
        components["tools"] = ComponentStatus(
            status="ok",
            detail=f"count={len(names)} | names={','.join(names[:8])}{'...' if len(names) > 8 else ''}",
        )
    except Exception as exc:
        components["tools"] = ComponentStatus(status="degraded", detail=str(exc))

    # ── System ────────────────────────────────────────────────────────────────
    gpu_info = _gpu_info()
    system_detail_parts = [
        f"python={sys.version.split()[0]}",
        f"torch={torch.__version__}",
        f"cuda={'available' if torch.cuda.is_available() else 'unavailable'}",
        f"platform={platform.system()}",
    ]
    if gpu_info:
        system_detail_parts.append(f"gpu={gpu_info.get('gpu_name', '?')}")
    components["system"] = ComponentStatus(
        status="ok",
        detail=" | ".join(system_detail_parts),
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000)
    components["health_check"] = ComponentStatus(
        status="ok",
        detail=f"check_ms={elapsed_ms}",
    )

    return HealthResponse(
        status=overall,  # type: ignore[arg-type]
        version=APP_VERSION,
        components=components,
    )
