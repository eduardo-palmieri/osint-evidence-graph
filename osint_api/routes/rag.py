from __future__ import annotations

from fastapi import APIRouter

from osint_api.schemas import (
    RAGIngestRequest,
    RAGQueryRequest,
    RAGQueryResponse,
)
from osint_api.services.model_service import get_model_service
from osint_api.services.rag_singleton import get_rag_service

router = APIRouter(prefix="/rag", tags=["rag"])

rag_service = get_rag_service()
model_service = get_model_service()


@router.post("/ingest")
async def ingest_rag(req: RAGIngestRequest):
    doc = rag_service.ingest_document(
        content=req.content,
        source=req.source,
        title=req.title,
        doc_id=req.doc_id,
        metadata=req.metadata,
    )
    return {"status": "ingested", "document": doc}


@router.post("/query", response_model=RAGQueryResponse)
async def query_rag(req: RAGQueryRequest):
    hits = rag_service.query(req.query, top_k=req.top_k)

    evidence_lines: list[str] = []
    for hit in hits:
        metadata = hit.get("metadata", {}) or {}
        source = metadata.get("source", "unknown")
        title = metadata.get("title") or ""
        content = (hit.get("content") or "").strip()
        score = hit.get("score", 0.0)

        line = f"Source: {source} | Score: {score}"
        if title:
            line += f" | Title: {title}"
        line += f" | Content: {content[:300]}"
        evidence_lines.append(line)

    answer = model_service.generate_grounded_summary(
        target=req.query,
        target_type="query",
        objective=req.objective or "Summarize retrieved RAG evidence",
        evidence_lines=[],
        rag_lines=evidence_lines,
    )

    return RAGQueryResponse(
        query=req.query,
        hits=hits,
        answer=answer,
    )