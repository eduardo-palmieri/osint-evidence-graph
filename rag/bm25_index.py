"""
In-memory BM25 index for sparse keyword retrieval.

BM25 complements dense search particularly well for OSINT:
  - Exact CVE IDs, IP addresses, domain names, hash values
  - Rare threat actor aliases not well-represented in embedding space
  - Precise terminology (e.g. "CVE-2023-44487" vs semantic proximity)

The index is rebuilt from the Qdrant vector store at startup
and updated incrementally as new documents are added.
"""
from __future__ import annotations

import logging
import pickle
import re
import threading
from pathlib import Path
from typing import Any

from rank_bm25 import BM25Okapi

logger = logging.getLogger(__name__)

# Tokenizer tuned for OSINT content: preserves CVE IDs, IPs, hashes, domains
_TOKEN_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._\-]*[A-Za-z0-9])?")


def _tokenize(text: str) -> list[str]:
    """
    Tokenize preserving OSINT identifiers intact.
    Examples:
      "CVE-2023-1234"   → ["CVE-2023-1234"]
      "8.8.8.8"         → ["8.8.8.8"]
      "example.com"     → ["example.com"]
      "SHA256: abc123"  → ["SHA256", "abc123"]
    """
    return _TOKEN_RE.findall(text.lower())


class BM25Index:
    def __init__(self) -> None:
        self._docs: list[dict[str, Any]] = []   # {id, content, metadata}
        self._index: BM25Okapi | None = None
        self._lock = threading.Lock()

    def _rebuild(self) -> None:
        """Rebuild BM25 index from current document list. Called under lock."""
        if not self._docs:
            self._index = None
            return
        corpus = [_tokenize(d["content"]) for d in self._docs]
        self._index = BM25Okapi(corpus)

    def add_documents(self, docs: list[dict[str, Any]]) -> None:
        """
        Add documents to the index. Each doc must have {id, content, metadata}.
        Skips duplicates by ID.
        """
        with self._lock:
            existing_ids = {d["id"] for d in self._docs}
            new_docs = [d for d in docs if d["id"] not in existing_ids]
            if not new_docs:
                return
            self._docs.extend(new_docs)
            self._rebuild()
            logger.debug("BM25 index rebuilt: %d documents", len(self._docs))

    def add_document(self, doc_id: str, content: str, metadata: dict[str, Any]) -> None:
        self.add_documents([{"id": doc_id, "content": content, "metadata": metadata}])

    def search(self, query: str, top_k: int = 20) -> list[dict[str, Any]]:
        """
        BM25 keyword search. Returns top_k results sorted by BM25 score.
        Each result: {id, score, content, metadata}.
        """
        with self._lock:
            if self._index is None or not self._docs:
                return []

            tokens = _tokenize(query)
            if not tokens:
                return []

            scores = self._index.get_scores(tokens)
            ranked = sorted(
                zip(range(len(self._docs)), scores),
                key=lambda x: x[1],
                reverse=True,
            )

            results = []
            for idx, score in ranked[:top_k]:
                if score <= 0:
                    break
                doc = self._docs[idx]
                results.append({
                    "id": doc["id"],
                    "score": float(score),
                    "content": doc["content"],
                    "metadata": doc["metadata"],
                })

            return results

    def save(self, path: str) -> None:
        """Persist index to disk so it survives restarts without rebuilding from Qdrant."""
        with self._lock:
            data = {"docs": self._docs}
            try:
                with open(path, "wb") as f:
                    pickle.dump(data, f, protocol=pickle.HIGHEST_PROTOCOL)
                logger.info("BM25 index saved: %d docs → %s", len(self._docs), path)
            except Exception as exc:
                logger.warning("BM25 save failed: %s", exc)

    def load(self, path: str) -> bool:
        """Load index from disk. Returns True if successful, False if file missing/corrupt."""
        p = Path(path)
        if not p.exists():
            return False
        try:
            with open(path, "rb") as f:
                data = pickle.load(f)
            with self._lock:
                self._docs = data.get("docs", [])
                self._rebuild()
            logger.info("BM25 index loaded: %d docs from %s", len(self._docs), path)
            return True
        except Exception as exc:
            logger.warning("BM25 load failed (%s) — will rebuild from Qdrant", exc)
            return False

    def __len__(self) -> int:
        return len(self._docs)
