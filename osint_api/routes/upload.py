"""
POST /upload — multimodal file ingestion endpoint.

Accepts any supported file type (PDF, DOCX, XLSX, PPTX, CSV, HTML, email,
image, audio, video) and converts it to text via the multimodal processor
pipeline. The extracted text is:

  1. Optionally stored in the RAG knowledge base (store_in_rag=true, default)
  2. Optionally used as the query for an OSINT investigation (query parameter)
  3. Always returned as plain text in the response

This preserves full backward compatibility — the existing /query, /rag, and
/investigations routes are completely unchanged.
"""
from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, File, Form, HTTPException, UploadFile, status
from pydantic import BaseModel

from osint_api.middleware.rate_limiter import RateLimitedDep
from osint_api.services.rag_singleton import get_rag_service
from multimodal.detector import ModalityDetector
from multimodal.dispatch import dispatch_processor

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/upload", tags=["upload"])

_detector = ModalityDetector()


class UploadResponse(BaseModel):
    filename: str
    modality: str
    text_length: int
    extracted_text: str
    rag_stored: bool
    rag_chunks: int
    osint_query_hint: str
    entity_count: int = 0
    entities_preview: list[dict] = []


@router.post(
    "",
    response_model=UploadResponse,
    summary="Upload a file for multimodal OSINT analysis",
    description=(
        "Converts any supported file into text and optionally ingests it into the "
        "RAG knowledge base. Supported formats: PDF, DOCX, XLSX, PPTX, CSV, HTML, "
        "EML (email), PNG/JPEG/BMP/TIFF (images with OCR), MP3/WAV/M4A (audio), "
        "MP4/MKV (video), source code, JSON, Markdown, plain text.\n\n"
        "After uploading, use the returned `osint_query_hint` as the body for "
        "**POST /query** to run an OSINT investigation on the extracted content."
    ),
)
async def upload_file(
    _auth: RateLimitedDep,
    file: UploadFile = File(..., description="File to process"),
    store_in_rag: bool = Form(
        default=True,
        description="Ingest extracted text into the RAG knowledge base.",
    ),
    query: str = Form(
        default="",
        description=(
            "Optional OSINT query to run against the extracted content. "
            "Leave empty to just extract and store."
        ),
    ),
    source_label: str = Form(
        default="",
        description="Label for RAG metadata (e.g. 'threat_report_2024', 'email_phishing').",
    ),
) -> UploadResponse:
    from osint_api.config import get_settings
    settings = get_settings()

    # Size guard
    data = await file.read()
    if len(data) > settings.upload_max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File too large. Maximum is {settings.upload_max_bytes // (1024*1024)} MB.",
        )

    filename = file.filename or "unnamed"
    modality = _detector.detect(filename, data[:512])
    processor = dispatch_processor(modality)

    logger.info("Processing upload: %s (modality=%s, size=%d bytes)", filename, modality, len(data))

    extracted = processor.process_bytes_safe(data, filename)

    rag_chunks = 0
    rag_stored = False

    if store_in_rag and extracted.strip():
        try:
            rag = get_rag_service()
            result = rag.ingest_document(
                content=extracted,
                source=source_label or f"upload:{filename}",
                title=filename,
                metadata={"modality": modality, "original_filename": filename},
            )
            rag_chunks = result.get("chunks_ingested", 0)
            rag_stored = True
            logger.info("Ingested %d chunks from %s into RAG", rag_chunks, filename)
        except Exception as exc:
            logger.warning("RAG ingest failed for %s: %s", filename, exc)

    # Entity extraction on the extracted text
    entity_count = 0
    entities_preview: list[dict] = []
    if extracted.strip():
        try:
            from osint_api.services.entity_extractor import extract_entities
            ent_result = extract_entities(
                extracted,
                source=source_label or f"upload:{filename}",
                use_spacy=True,
            )
            entity_count = ent_result.entity_count
            entities_preview = [
                {"label": e.label, "value": e.value, "count": e.count}
                for e in ent_result.entities[:20]
            ]
        except Exception as exc:
            logger.warning("Entity extraction failed for %s: %s", filename, exc)

    # Generate a helpful OSINT query hint based on the modality
    hint = query or _generate_query_hint(filename, modality.value, extracted)

    return UploadResponse(
        filename=filename,
        modality=modality.value,
        text_length=len(extracted),
        extracted_text=extracted[:5000],   # return first 5000 chars in response
        rag_stored=rag_stored,
        rag_chunks=rag_chunks,
        osint_query_hint=hint,
        entity_count=entity_count,
        entities_preview=entities_preview,
    )


def _generate_query_hint(filename: str, modality: str, text: str) -> str:
    """Suggest an OSINT query based on the file type and content."""
    if modality == "email":
        return f"Analyse this email from {filename} for phishing indicators, sender reputation, and suspicious links."
    if modality == "pdf":
        return f"Extract threat intelligence, IOCs, and key entities from this document: {filename}"
    if modality == "image":
        return f"Analyse this image for OSINT indicators, text content, and metadata: {filename}"
    if modality == "audio":
        return f"Analyse this audio transcript for persons of interest, locations, and events: {filename}"
    if modality == "video":
        return f"Identify entities, locations, and events in this video: {filename}"
    if modality in ("xlsx", "csv"):
        return f"Analyse this data file for suspicious patterns, known IOCs, and entity relationships: {filename}"
    return f"Analyse the extracted content from {filename} for OSINT indicators."
