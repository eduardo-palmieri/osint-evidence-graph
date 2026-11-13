from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-zA-Z0-9_\-]{2,}", text.lower())


class NativeVectorStore:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.write_text("", encoding="utf-8")

    def add_document(self, content: str, metadata: dict[str, Any]) -> dict[str, Any]:
        doc = {"content": content, "metadata": metadata}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(doc, ensure_ascii=False) + "\n")
        return doc

    def _load(self) -> list[dict[str, Any]]:
        docs = []
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    docs.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return docs

    def search(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        q = Counter(_tokenize(query))
        q_norm = math.sqrt(sum(v * v for v in q.values())) or 1.0
        scored = []
        for doc in self._load():
            d = Counter(_tokenize(doc.get("content", "")))
            d_norm = math.sqrt(sum(v * v for v in d.values())) or 1.0
            dot = sum(q[t] * d.get(t, 0) for t in q)
            score = dot / (q_norm * d_norm)
            if score > 0:
                scored.append({**doc, "score": round(float(score), 4)})
        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[:top_k]
