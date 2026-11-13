"""
POST /query  — unified OSINT query endpoint (JSON response)
POST /query/stream — same, but streams the report as Server-Sent Events

Auto-detects target type from the query string when not provided.
Delegates to OSINTOrchestrator for tool selection and evidence collection.
"""
from __future__ import annotations

import asyncio
import json
import queue
import re
import threading
import time

from fastapi import APIRouter
from fastapi.responses import StreamingResponse

from osint_api.middleware.rate_limiter import RateLimitedDep
from security.input_sanitizer import sanitize
from osint_api.schemas import (
    InvestigationRequest,
    ModeType,
    QueryRequest,
    QueryResponse,
    TargetType,
)
from osint_api.services.model_service import get_model_service
from osint_api.services.orchestrator import OSINTOrchestrator

router = APIRouter(prefix="/query", tags=["query"])
_orchestrator = OSINTOrchestrator()
_model_svc = get_model_service()

# ── target type auto-detection ─────────────────────────────────────────────────

_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$")
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
# Username: lowercase-dominant, may contain digits/underscore/dot/dash, no spaces
_USERNAME_RE = re.compile(r"^[a-z][a-z0-9_.\-]{2,29}$")
_PHONE_RE = re.compile(r"^\+?[\d\s\-().]{7,20}$")
# Local-format phone numbers (no leading +): UK 07xxx (11 digits), US 10-digit, etc.
_PHONE_LOCAL_RE = re.compile(r"^0\d{9,10}$|^\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}$")
# Name particles — not identifying on their own but valid in names
_NAME_PARTICLES = {"da", "de", "do", "dos", "das", "di", "del", "della",
                   "van", "von", "bin", "bint", "al", "el", "la", "le",
                   "of", "the", "y", "e", "und"}

# Common English question/connector words that disqualify a person-name match
_QUERY_WORDS = {
    # Question words & auxiliary verbs
    "what", "who", "where", "when", "how", "why", "which", "is", "are",
    "was", "were", "has", "have", "had", "does", "do", "did", "will",
    "can", "could", "should", "would", "may", "might", "shall",
    # Conjunctions / prepositions
    "and", "or", "not", "but", "if", "then", "that", "this", "these",
    "those", "with", "about", "from", "for", "at", "in", "on", "by",
    "an", "a", "it", "its",
    # Common action verbs used in queries
    "find", "get", "show", "tell", "give", "search", "look", "check",
    "list", "explain", "describe", "investigate", "analyze", "report",
    # Geographic directions (north korea, south america, etc.)
    "north", "south", "east", "west", "central", "upper", "lower",
    # Common topic nouns that appear in queries but never in names
    "missile", "nuclear", "attack", "war", "crisis", "conflict", "hack",
    "breach", "leak", "threat", "malware", "exploit", "vulnerability",
    "election", "scandal", "corruption", "sanction", "embargo",
    "company", "group", "network", "operation", "program", "project",
    "news", "report", "data", "information", "intelligence",
}


def _is_person_name(q: str) -> bool:
    """
    True if q looks like a human name.
    Handles any case and name particles (da, de, von, van, al…).
    Requires 2–6 words, at least 2 significant words, no question/connector words.
    """
    words = q.strip().split()
    if not (2 <= len(words) <= 6):
        return False
    if re.search(r"[0-9@#$%^&*()\[\]{}/\\|<>_]", q):
        return False
    # If any word is a common English query/connector word, it's not a name
    if any(w.lower() in _QUERY_WORDS for w in words):
        return False
    significant = [
        w for w in words
        if w.lower() not in _NAME_PARTICLES and len(w) >= 2 and w.isalpha()
    ]
    return len(significant) >= 2


def _detect_target_type(query: str) -> TargetType:
    q = query.strip()
    if _IP_RE.match(q):
        return "ip"
    if _EMAIL_RE.match(q):
        return "email"
    if _CVE_RE.match(q):
        return "cve"
    if _DOMAIN_RE.match(q) and " " not in q:
        return "domain"
    if _PHONE_RE.match(q) and (q.startswith("+") or _PHONE_LOCAL_RE.match(q)):
        return "phone"
    if _is_person_name(q):
        return "person"
    # Username: lowercase-dominant single token (elonmusk, john_doe)
    if _USERNAME_RE.match(q) and " " not in q:
        return "username"
    return "query"


def _extract_confidence(report: str) -> str:
    m = re.search(r"Confidence:\s*(Low|Medium|High)", report, re.IGNORECASE)
    return m.group(1).capitalize() if m else "Unknown"


# ── JSON response endpoint ─────────────────────────────────────────────────────

@router.post(
    "",
    response_model=QueryResponse,
    summary="Run an OSINT query",
    description=(
        "Auto-selects OSINT tools based on target type, collects evidence, "
        "and returns a structured intelligence report. "
        "Set `mode=narrative` for a model-generated analyst-style report "
        "(slower). Set `use_rag=true` to augment with RAG knowledge base."
    ),
)
async def query(req: QueryRequest, _auth: RateLimitedDep) -> QueryResponse:
    t0 = time.monotonic()

    san = sanitize(req.query, field_name="query")
    if san.findings:
        import logging
        logging.getLogger(__name__).warning("Query input findings: %s", san.findings)

    target_type: TargetType = req.target_type or _detect_target_type(san.cleaned)

    investigation = InvestigationRequest(
        target=san.cleaned,
        target_type=target_type,
        objective=f"OSINT query: {san.cleaned}",
        tools=req.tools,
        mode=req.mode,
        use_rag=req.use_rag,
        max_results_per_tool=req.max_results_per_tool,
        store_results_in_rag=req.store_results_in_rag,
    )

    result = await _orchestrator.investigate(investigation)

    duration_ms = round((time.monotonic() - t0) * 1000, 1)
    evidence_count = sum(len(e.hits) for e in result.evidence)

    return QueryResponse(
        query=req.query,
        target_type=target_type,
        mode=result.mode,  # type: ignore[arg-type]
        report=result.report,
        confidence=_extract_confidence(result.report),
        sources_used=result.selected_tools,
        evidence_count=evidence_count,
        rag_hits_count=len(result.rag_hits),
        duration_ms=duration_ms,
    )


# ── SSE streaming endpoint ─────────────────────────────────────────────────────

@router.post(
    "/stream",
    summary="Stream an OSINT narrative report (SSE)",
    description=(
        "Returns a `text/event-stream` response. Each SSE event is a JSON object:\n\n"
        "- `{\"token\": \"...\", \"done\": false}` — partial output token\n"
        "- `{\"done\": true, \"report\": \"...\"}` — final assembled report\n"
        "- `{\"error\": \"...\"}` — generation error\n\n"
        "Evidence collection happens before streaming starts. "
        "Streaming only applies to narrative generation (`mode=narrative`). "
        "For `grounded` or `rag` mode the full report is returned as a single event."
    ),
    response_class=StreamingResponse,
)
async def stream_query(req: QueryRequest, _auth: RateLimitedDep) -> StreamingResponse:
    san = sanitize(req.query, field_name="query")
    if san.findings:
        import logging
        logging.getLogger(__name__).warning("Stream query input findings: %s", san.findings)

    target_type: TargetType = req.target_type or _detect_target_type(san.cleaned)

    investigation = InvestigationRequest(
        target=san.cleaned,
        target_type=target_type,
        objective=f"OSINT query: {san.cleaned}",
        tools=req.tools,
        mode=req.mode,
        use_rag=req.use_rag,
        max_results_per_tool=req.max_results_per_tool,
        store_results_in_rag=req.store_results_in_rag,
    )

    # Collect evidence synchronously before streaming
    selected_tools, evidence = await _orchestrator.collect(investigation)
    evidence_lines = _orchestrator._evidence_lines(evidence)

    if req.mode == "narrative":
        rag_lines: list[str] = []
        if req.use_rag:
            from osint_api.services.rag_singleton import get_rag_service
            rag_hits = get_rag_service().query(req.query, top_k=8)
            rag_lines = _orchestrator._rag_lines(rag_hits)

        prompt = _orchestrator.build_narrative_prompt(investigation, evidence_lines, rag_lines)

        return StreamingResponse(
            _sse_narrative_stream(prompt),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",  # disable nginx buffering
            },
        )
    else:
        # Non-narrative modes are already deterministic — return as single event
        rag_lines_grounded: list[str] = []
        if req.use_rag or req.mode == "rag":
            from osint_api.services.rag_singleton import get_rag_service
            rag_hits = get_rag_service().query(req.query, top_k=8)
            rag_lines_grounded = _orchestrator._rag_lines(rag_hits)

        loop = asyncio.get_event_loop()
        report = await loop.run_in_executor(
            None,
            lambda: _model_svc.generate_grounded_summary(
                target=san.cleaned,
                target_type=target_type,
                objective=f"OSINT query: {san.cleaned}",
                evidence_lines=evidence_lines,
                rag_lines=rag_lines_grounded if req.mode == "rag" else [],
            ),
        )

        async def _single_event():
            yield f"data: {json.dumps({'token': report, 'done': True, 'report': report})}\n\n"

        return StreamingResponse(
            _single_event(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache"},
        )


async def _sse_narrative_stream(prompt: str):
    """
    Runs the synchronous token generator in a background thread,
    passing tokens to the async generator via a thread-safe queue.
    """
    token_q: queue.Queue[str | None | Exception] = queue.Queue()
    loop = asyncio.get_event_loop()

    def _generate() -> None:
        try:
            for token in _model_svc.stream_narrative(prompt):
                loop.call_soon_threadsafe(token_q.put_nowait, token)
        except Exception as exc:
            loop.call_soon_threadsafe(token_q.put_nowait, exc)
        finally:
            loop.call_soon_threadsafe(token_q.put_nowait, None)

    thread = threading.Thread(target=_generate, daemon=True)
    thread.start()

    collected: list[str] = []
    while True:
        try:
            item = await asyncio.wait_for(
                asyncio.get_event_loop().run_in_executor(None, token_q.get),
                timeout=30.0,
            )
        except asyncio.TimeoutError:
            yield f"data: {json.dumps({'error': 'Generation timed out'})}\n\n"
            break

        if item is None:
            break

        if isinstance(item, Exception):
            yield f"data: {json.dumps({'error': str(item)})}\n\n"
            break

        collected.append(item)
        yield f"data: {json.dumps({'token': item, 'done': False})}\n\n"

    full_report = "".join(collected)
    yield f"data: {json.dumps({'token': '', 'done': True, 'report': full_report})}\n\n"
