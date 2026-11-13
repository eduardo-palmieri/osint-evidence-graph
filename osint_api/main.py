"""
OSINT API — main application entry point.

Startup order (FastAPI lifespan):
  1. Configure structured JSON logging
  2. Load local LLM + tokenizer (fail-fast if checkpoint missing)
  3. Initialise RAG service (Qdrant v2 or Jaccard fallback)
  Subsequent requests never block on cold-load.

API versioning:
  All routes are mounted under /v1/.
  /health is mounted at root level for load-balancer compatibility.

Error contract:
  All 4xx/5xx responses use RFC 7807 Problem Details
  (Content-Type: application/problem+json).

Run:
  uvicorn osint_api.main:app --reload --port 8000
"""
from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from osint_api.config import get_settings
from osint_api.logging_config import configure_logging
from osint_api.middleware.audit_logger import AuditLogMiddleware
from osint_api.middleware.security_headers import SecurityHeadersMiddleware
from osint_api.routes.extract import router as extract_router
from osint_api.routes.settings import router as settings_router
from osint_api.routes.health import router as health_router
from osint_api.routes.investigations import router as investigations_router
from osint_api.routes.query import router as query_router
from osint_api.routes.rag import router as rag_router
from osint_api.routes.tools import router as tools_router
from osint_api.routes.upload import router as upload_router
from osint_api.routes.entities import router as entities_router

settings = get_settings()
configure_logging(level=settings.log_level)
logger = logging.getLogger(__name__)

APP_VERSION = "0.3.0"


# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    t0 = time.perf_counter()
    logger.info("Starting OSINT API", extra={"version": APP_VERSION})

    # Model
    try:
        from osint_api.services.model_service import get_model_service, GeminiModelService
        svc = get_model_service()
        if isinstance(svc, GeminiModelService):
            logger.info("LLM loaded", extra={"type": "GeminiModelService",
                                              "model": svc.settings.gemini_model,
                                              "providers": [p["name"] for p in svc._providers]})
        else:
            svc._load()
            logger.info("LLM loaded", extra={"device": svc.device, "dtype": str(svc._dtype)})
    except FileNotFoundError as exc:
        logger.warning("LLM checkpoint not found — narrative mode disabled", extra={"error": str(exc)})
    except Exception as exc:
        logger.error("LLM failed to load", extra={"error": str(exc)})

    # RAG
    try:
        from osint_api.services.rag_singleton import get_rag_service
        rag = get_rag_service()
        logger.info("RAG ready", extra={"type": type(rag).__name__, "docs": rag.document_count()})
    except Exception as exc:
        logger.warning("RAG init failed", extra={"error": str(exc)})

    elapsed = (time.perf_counter() - t0) * 1000
    logger.info("OSINT API startup complete", extra={"startup_ms": round(elapsed)})

    yield  # API is live

    logger.info("OSINT API shutting down")


# ── Application ───────────────────────────────────────────────────────────────

app = FastAPI(
    title="OSINT LLM API",
    version=APP_VERSION,
    description=(
        "Locally-hosted OSINT intelligence system. The LLM runs entirely on your GPU — "
        "no cloud inference, no external model calls.\n\n"
        "Includes hybrid RAG retrieval (Qdrant + BM25), multi-source tool orchestration "
        "(Shodan, Censys, VirusTotal, NVD, and more), IOC extraction, entity/knowledge "
        "graph extraction, multimodal file processing, and report generation.\n\n"
        "**API version:** All routes are under `/v1/`. The `/health` endpoint is also "
        "available at root level for load-balancer probes.\n\n"
        "**Authentication:** Set `X-API-Key` header. Auth disabled when `OSINT_API_KEYS` "
        "env var is empty (dev mode).\n\n"
        "**Rate limiting:** 60 requests / 60 seconds per API key (sliding window)."
    ),
    contact={"name": "OSINT LLM Project"},
    license_info={"name": "MIT"},
    openapi_tags=[
        {"name": "query",          "description": "Primary OSINT query interface with streaming support."},
        {"name": "extract",        "description": "Regex-based IOC and entity extraction."},
        {"name": "investigations", "description": "Full-control investigation endpoint."},
        {"name": "upload",         "description": "Multimodal file upload: PDF, DOCX, XLSX, images, audio, video."},
        {"name": "entities",       "description": "Named entity recognition and knowledge graph extraction."},
        {"name": "rag",            "description": "RAG knowledge base ingest and retrieval."},
        {"name": "tools",          "description": "Individual OSINT tool invocation."},
        {"name": "health",         "description": "Service and component health checks."},
        {"name": "settings",       "description": "Runtime configuration."},
    ],
    lifespan=lifespan,
    # Docs available at /docs (Swagger) and /redoc
    docs_url="/docs",
    redoc_url="/redoc",
)


# ── Middleware ────────────────────────────────────────────────────────────────

app.add_middleware(AuditLogMiddleware)
app.add_middleware(SecurityHeadersMiddleware)


# ── Request timing middleware ─────────────────────────────────────────────────

@app.middleware("http")
async def log_requests(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    ms = round((time.perf_counter() - t0) * 1000)
    logger.info(
        "http",
        extra={
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "ms": ms,
        },
    )
    response.headers["X-Response-Time-Ms"] = str(ms)
    return response


# ── Exception handlers — RFC 7807 Problem Details ─────────────────────────────

def _problem(
    status_code: int,
    title: str,
    detail: str,
    type_slug: str,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "type": f"https://osint-api.local/errors/{type_slug}",
            "title": title,
            "status": status_code,
            "detail": detail,
        },
        headers={"Content-Type": "application/problem+json"},
    )


@app.exception_handler(404)
async def not_found(_req: Request, _exc: Exception) -> JSONResponse:
    return _problem(404, "Not Found", "The requested endpoint does not exist.", "not-found")


@app.exception_handler(405)
async def method_not_allowed(_req: Request, _exc: Exception) -> JSONResponse:
    return _problem(405, "Method Not Allowed", "HTTP method not supported for this endpoint.", "method-not-allowed")


@app.exception_handler(422)
async def validation_error(_req: Request, exc: Exception) -> JSONResponse:
    from fastapi.exceptions import RequestValidationError
    errors = []
    if isinstance(exc, RequestValidationError):
        errors = [{"field": ".".join(str(l) for l in e["loc"]), "message": e["msg"]} for e in exc.errors()]
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "type": "https://osint-api.local/errors/validation-error",
            "title": "Validation Error",
            "status": 422,
            "detail": "One or more request fields failed validation.",
            "errors": errors,
        },
        headers={"Content-Type": "application/problem+json"},
    )


@app.exception_handler(500)
async def internal_error(_req: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error", extra={"error": str(exc)})
    return _problem(500, "Internal Server Error", "An unexpected error occurred.", "internal-error")


# ── Routers — /v1/ prefix ────────────────────────────────────────────────────
#
# /health is also mounted at root (no prefix) so load-balancers and Docker
# healthcheck probes can reach it without the /v1 path.

app.include_router(health_router)                            # /health (root)
app.include_router(health_router,  prefix="/v1")             # /v1/health

app.include_router(settings_router,      prefix="/v1")
app.include_router(query_router,         prefix="/v1")
app.include_router(extract_router,       prefix="/v1")
app.include_router(investigations_router, prefix="/v1")
app.include_router(upload_router,        prefix="/v1")
app.include_router(entities_router,      prefix="/v1")
app.include_router(rag_router,           prefix="/v1")
app.include_router(tools_router,         prefix="/v1")
