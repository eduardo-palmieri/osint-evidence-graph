"""
Entity & knowledge graph extraction endpoint.

POST /entities
  Accepts raw text (or the text from a prior upload), runs regex + spaCy NER,
  builds a co-occurrence graph, and returns structured entities + relationships
  in the caller's preferred format (default / JSON-LD / Cytoscape.js).
"""
from __future__ import annotations

import logging
import time

from fastapi import APIRouter, HTTPException, status

from osint_api.schemas import EntityRequest, EntityResponse, EntityInfo, RelationshipInfo

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/entities", tags=["entities"])


@router.post(
    "",
    response_model=EntityResponse,
    summary="Extract entities and build knowledge graph",
    description=(
        "Runs regex + optional spaCy NER on the supplied text. "
        "Returns structured entities (persons, orgs, IPs, domains, CVEs, hashes, …) "
        "and co-occurrence relationships in your choice of format."
    ),
)
async def extract_entities_endpoint(req: EntityRequest) -> EntityResponse:
    t0 = time.perf_counter()

    try:
        from osint_api.services.entity_extractor import extract_entities
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Entity extractor unavailable: {exc}",
        )

    try:
        result = extract_entities(
            text=req.text,
            source=req.source,
            use_spacy=req.use_spacy,
            relationship_window=req.relationship_window,
        )
    except Exception as exc:
        logger.exception("Entity extraction failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Extraction error: {exc}",
        )

    elapsed = (time.perf_counter() - t0) * 1000
    logger.info(
        "Entities extracted: %d entities, %d relationships in %.0f ms",
        result.entity_count,
        result.relationship_count,
        elapsed,
    )

    graph = None
    if req.format == "json-ld":
        graph = result.to_json_ld()
    elif req.format == "cytoscape":
        graph = result.to_cytoscape()

    return EntityResponse(
        entity_count=result.entity_count,
        relationship_count=result.relationship_count,
        entities=[
            EntityInfo(
                id=e.id,
                label=e.label,
                value=e.value,
                count=e.count,
                sources=e.sources,
                metadata=e.metadata,
            )
            for e in result.entities
        ],
        relationships=[
            RelationshipInfo(
                id=r.id,
                source=r.source_id,
                target=r.target_id,
                relation=r.relation,
                weight=r.weight,
                evidence=r.evidence,
            )
            for r in result.relationships
        ],
        graph=graph,
    )
