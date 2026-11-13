"""
OSINT-aware document chunker.

Three strategies selected automatically per content type:
  - passthrough  : content already short (< min_chunk_chars); returned as-is
  - sentence     : split on sentence boundaries; good for social/news content
  - recursive    : split on paragraph → newline → sentence → word;
                   used for long OSINT reports and CVE descriptions

Each chunk carries the full source metadata so retrieval results are
always traceable back to their origin document.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Chunk:
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)
    chunk_index: int = 0
    total_chunks: int = 1

    def __post_init__(self) -> None:
        assert self.content.strip(), "Chunk content must not be empty"
        assert self.metadata.get("source"), "Chunk must carry a source field"


# ── helpers ───────────────────────────────────────────────────────────────────

_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")


def _split_sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENTENCE_SPLIT.split(text) if s.strip()]


def _recursive_split(
    text: str,
    chunk_size: int,
    overlap: int,
    separators: list[str],
) -> list[str]:
    """
    Recursively split text by the first separator that produces chunks
    small enough. Falls back to character-level splitting as a last resort.
    """
    if len(text) <= chunk_size:
        return [text]

    for sep in separators:
        parts = text.split(sep)
        if len(parts) == 1:
            continue

        chunks: list[str] = []
        current = ""

        for part in parts:
            candidate = (current + sep + part).strip() if current else part.strip()
            if len(candidate) <= chunk_size:
                current = candidate
            else:
                if current:
                    chunks.append(current)
                # Part itself exceeds chunk_size — recurse with remaining seps
                remaining_seps = separators[separators.index(sep) + 1 :]
                if remaining_seps:
                    chunks.extend(_recursive_split(part, chunk_size, overlap, remaining_seps))
                else:
                    # Hard character split
                    for i in range(0, len(part), chunk_size - overlap):
                        chunks.append(part[i : i + chunk_size])
                current = part[-overlap:] if overlap else ""

        if current:
            chunks.append(current)

        return [c for c in chunks if c.strip()]

    # No separator worked — hard split
    return [text[i : i + chunk_size] for i in range(0, len(text), chunk_size - overlap)]


# ── public API ────────────────────────────────────────────────────────────────

_DEFAULT_CHUNK_SIZE = 512
_DEFAULT_OVERLAP = 64
_DEFAULT_SEPARATORS = ["\n\n", "\n", ". ", " "]
_PASSTHROUGH_THRESHOLD = 400   # content shorter than this → single chunk
_SENTENCE_THRESHOLD = 800      # content shorter than this → sentence split


def chunk_document(
    content: str,
    metadata: dict[str, Any],
    chunk_size: int = _DEFAULT_CHUNK_SIZE,
    overlap: int = _DEFAULT_OVERLAP,
) -> list[Chunk]:
    """
    Split a document into chunks, selecting the strategy based on content length.

    Args:
        content:    raw document text
        metadata:   must contain at least {"source": str}; carried into every chunk
        chunk_size: target max characters per chunk
        overlap:    characters of overlap between adjacent chunks

    Returns:
        List of Chunk objects, always non-empty.
    """
    assert metadata.get("source"), "metadata must include 'source'"
    content = content.strip()
    if not content:
        return []

    if len(content) <= _PASSTHROUGH_THRESHOLD:
        strategy = "passthrough"
        raw_chunks = [content]
    elif len(content) <= _SENTENCE_THRESHOLD:
        strategy = "sentence"
        sentences = _split_sentences(content)
        raw_chunks = []
        current = ""
        for s in sentences:
            candidate = (current + " " + s).strip() if current else s
            if len(candidate) <= chunk_size:
                current = candidate
            else:
                if current:
                    raw_chunks.append(current)
                current = s
        if current:
            raw_chunks.append(current)
        raw_chunks = raw_chunks or [content]
    else:
        strategy = "recursive"
        raw_chunks = _recursive_split(content, chunk_size, overlap, _DEFAULT_SEPARATORS)

    total = len(raw_chunks)
    return [
        Chunk(
            content=text,
            metadata={**metadata, "chunk_strategy": strategy},
            chunk_index=i,
            total_chunks=total,
        )
        for i, text in enumerate(raw_chunks)
        if text.strip()
    ]


def chunk_alpaca_record(record: dict[str, Any]) -> list[Chunk]:
    """
    Convert a Phase 1 Alpaca JSONL record into retrieval chunks.

    Instruction and output are indexed separately so that retrieval
    on a query like 'CVE analysis high severity' surfaces the output
    (where findings live) rather than just the instruction.
    """
    source = record.get("source", "unknown")
    domain = record.get("domain", "unknown")
    base_meta = {
        "source": source,
        "domain": domain,
        "record_type": "alpaca",
    }

    chunks: list[Chunk] = []

    instruction = (record.get("instruction") or "").strip()
    if instruction:
        chunks.extend(chunk_document(
            instruction,
            {**base_meta, "field": "instruction"},
        ))

    output = (record.get("output") or "").strip()
    if output:
        chunks.extend(chunk_document(
            output,
            {**base_meta, "field": "output"},
        ))

    return chunks
