from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any

from osint_api.config import get_settings
from osint_api.utils.imports import ensure_project_root_on_path

ensure_project_root_on_path()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _tokenize(text: str) -> list[str]:
    cleaned = "".join(ch.lower() if ch.isalnum() else " " for ch in (text or ""))
    return [t for t in cleaned.split() if t]


def _jaccard_score(a: str, b: str) -> float:
    sa = set(_tokenize(a))
    sb = set(_tokenize(b))
    if not sa or not sb:
        return 0.0
    inter = len(sa & sb)
    union = len(sa | sb)
    return inter / union if union else 0.0


def _stable_hash(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class NativeRAGService:
    """
    Lightweight native RAG store using JSONL persistence and lexical similarity.

    Goals:
    - self-contained for this new project
    - robust enough for small/medium evidence stores
    - deduplicate repeated ingest content
    """

    def __init__(self):
        self.settings = get_settings()
        project_root = Path(ensure_project_root_on_path())
        self.store_path = project_root / self.settings.rag_store_path
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.store_path.exists():
            self.store_path.write_text("", encoding="utf-8")

        self._lock = Lock()
        self._docs: list[dict[str, Any]] = []
        self._seen_hashes: set[str] = set()
        self._load()

    def _load(self) -> None:
        self._docs = []
        self._seen_hashes = set()

        if not self.store_path.exists():
            return

        with self.store_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    doc = json.loads(line)
                except json.JSONDecodeError:
                    continue

                content = (doc.get("content") or "").strip()
                if not content:
                    continue

                content_hash = doc.get("content_hash") or _stable_hash(content)
                doc["content_hash"] = content_hash

                if content_hash in self._seen_hashes:
                    continue

                self._seen_hashes.add(content_hash)
                self._docs.append(doc)

    def _append_doc(self, doc: dict[str, Any]) -> None:
        with self._lock:
            content = (doc.get("content") or "").strip()
            if not content:
                return

            content_hash = doc.get("content_hash") or _stable_hash(content)
            if content_hash in self._seen_hashes:
                return

            doc["content_hash"] = content_hash
            self._seen_hashes.add(content_hash)
            self._docs.append(doc)

            with self.store_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(doc, ensure_ascii=False) + "\n")

    def ingest_document(
        self,
        content: str,
        source: str = "manual",
        title: str | None = None,
        doc_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        metadata = metadata or {}
        content = (content or "").strip()
        if not content:
            raise ValueError("content cannot be empty")

        doc = {
            "doc_id": doc_id or _stable_hash(content)[:16],
            "content": content,
            "metadata": {
                "source": source,
                "title": title,
                **metadata,
            },
            "created_at": _utc_now(),
        }
        doc["content_hash"] = _stable_hash(content)

        self._append_doc(doc)
        return doc

    def ingest_tool_results(self, target: str, objective: str, tool_results: list[Any]) -> int:
        """
        Converts tool results into retrievable text memories.
        Returns number of newly added docs.
        """
        added = 0

        for tr in tool_results:
            source = getattr(tr, "source", "unknown")
            hits = getattr(tr, "hits", []) or []

            if not hits:
                continue

            for hit in hits:
                entity = getattr(hit, "entity", "") or ""
                entity_type = getattr(hit, "entity_type", "") or ""
                title = getattr(hit, "title", None)
                summary = getattr(hit, "summary", "") or ""
                confidence = getattr(hit, "confidence", 0.5)
                source_url = getattr(hit, "source_url", None)

                content = (
                    f"Target: {target}\n"
                    f"Objective: {objective}\n"
                    f"Source: {source}\n"
                    f"Entity: {entity}\n"
                    f"Type: {entity_type}\n"
                    f"Title: {title or ''}\n"
                    f"Summary: {summary}\n"
                    f"Confidence: {confidence}\n"
                    f"URL: {source_url or ''}"
                ).strip()

                before = len(self._seen_hashes)
                self.ingest_document(
                    content=content,
                    source=source,
                    title=title or entity or source,
                    metadata={
                        "target": target,
                        "objective": objective,
                        "entity": entity,
                        "entity_type": entity_type,
                        "confidence": confidence,
                        "source_url": source_url,
                        "kind": "tool_result",
                    },
                )
                after = len(self._seen_hashes)
                if after > before:
                    added += 1

        return added

    def _score_doc(self, query: str, doc: dict[str, Any]) -> float:
        content = doc.get("content", "")
        base = _jaccard_score(query, content)

        metadata = doc.get("metadata", {}) or {}
        confidence = metadata.get("confidence", 0.0)
        if isinstance(confidence, (int, float)):
            base += min(float(confidence), 1.0) * 0.05

        return round(base, 4)

    def _dedupe_hits(self, hits: list[dict[str, Any]], similarity_threshold: float = 0.92) -> list[dict[str, Any]]:
        deduped: list[dict[str, Any]] = []

        for hit in hits:
            content = (hit.get("content") or "").strip()
            if not content:
                continue

            is_duplicate = False
            for kept in deduped:
                kept_content = (kept.get("content") or "").strip()
                if _jaccard_score(content, kept_content) >= similarity_threshold:
                    is_duplicate = True
                    break

            if not is_duplicate:
                deduped.append(hit)

        return deduped

    def document_count(self) -> int:
        return len(self._docs)

    def query(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        query = (query or "").strip()
        if not query:
            return []

        scored: list[dict[str, Any]] = []
        for doc in self._docs:
            score = self._score_doc(query, doc)
            if score <= 0:
                continue

            scored.append(
                {
                    "doc_id": doc.get("doc_id"),
                    "content": doc.get("content", ""),
                    "metadata": doc.get("metadata", {}) or {},
                    "score": score,
                }
            )

        scored.sort(key=lambda x: x["score"], reverse=True)
        deduped = self._dedupe_hits(scored)
        return deduped[:top_k]