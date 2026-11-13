"""
Entity & relationship extraction for OSINT intelligence.

Uses spaCy for named entity recognition (NER) on any text — tool results,
uploaded documents, or raw intelligence reports.

Entity types extracted:
  PERSON, ORG, GPE (geo-political entity), LOC, DATE, TIME, MONEY, EVENT
  Plus OSINT-specific via regex: IP, DOMAIN, EMAIL, CVE, HASH, ASN, URL

Relationship extraction: co-occurrence within the same sentence is treated
as a weak relational edge (sufficient for OSINT knowledge graphs where
formal syntax parsing is too slow or unavailable).
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

# ── OSINT-specific regex patterns ─────────────────────────────────────────────

_RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)
_RE_IPV6 = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|"
    r"\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|"
    r"\b::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b"
)
_RE_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|gov|edu|mil|int|co|uk|de|ru|cn|onion|xyz|info|biz|"
    r"app|dev|cloud|tech|ai|me|tv|cc|to|sh|ly|gl|gg|vc|re|pm|ws)\b",
    re.IGNORECASE,
)
_RE_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_RE_MD5 = re.compile(r"\b[0-9a-fA-F]{32}\b")
_RE_SHA1 = re.compile(r"\b[0-9a-fA-F]{40}\b")
_RE_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_RE_ASN = re.compile(r"\bAS\d{1,6}\b", re.IGNORECASE)
_RE_URL = re.compile(
    r"https?://[^\s\]>\"'<,;)]+",
    re.IGNORECASE,
)
_RE_MITRE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_RE_BTC = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")

# Private/loopback IPs to skip
_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return not any(addr in net for net in _PRIVATE_NETS)
    except ValueError:
        return False


# ── Data structures ───────────────────────────────────────────────────────────

@dataclass
class Entity:
    id: str
    label: str               # PERSON / ORG / IP / DOMAIN / CVE / etc.
    value: str               # canonical text
    count: int = 1           # occurrences across all text
    sources: list[str] = field(default_factory=list)   # source labels
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "value": self.value,
            "count": self.count,
            "sources": self.sources,
            "metadata": self.metadata,
        }


@dataclass
class Relationship:
    source_id: str
    target_id: str
    relation: str            # "co-occurs", "mentions", "links-to", etc.
    weight: float = 1.0
    evidence: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        return f"{self.source_id}__{self.relation}__{self.target_id}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source_id,
            "target": self.target_id,
            "relation": self.relation,
            "weight": self.weight,
            "evidence": self.evidence[:3],
        }


@dataclass
class ExtractionResult:
    entities: list[Entity]
    relationships: list[Relationship]
    entity_count: int
    relationship_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "entities": [e.to_dict() for e in self.entities],
            "relationships": [r.to_dict() for r in self.relationships],
            "entity_count": self.entity_count,
            "relationship_count": self.relationship_count,
        }

    def to_json_ld(self) -> dict[str, Any]:
        """Exports as JSON-LD knowledge graph."""
        nodes = []
        for e in self.entities:
            nodes.append({
                "@id": f"urn:osint:{e.id}",
                "@type": e.label,
                "name": e.value,
                "count": e.count,
                "sources": e.sources,
            })

        edges = []
        for r in self.relationships:
            edges.append({
                "@type": "Relationship",
                "subject": f"urn:osint:{r.source_id}",
                "predicate": r.relation,
                "object": f"urn:osint:{r.target_id}",
                "weight": r.weight,
            })

        return {
            "@context": {
                "osint": "https://osint-api.local/ontology#",
                "name": "https://schema.org/name",
                "count": "osint:occurrenceCount",
                "sources": "osint:sources",
            },
            "@graph": nodes + edges,
        }

    def to_cytoscape(self) -> dict[str, Any]:
        """
        Returns a Cytoscape.js-compatible elements dict for graph rendering.
        Each node gets a `group` ('nodes') and data with id, label, value, count.
        Each edge gets group='edges' and data with source/target/relation.
        """
        elements = []

        # Colour map by entity label
        colour_map = {
            "IP": "#e74c3c",
            "DOMAIN": "#e67e22",
            "EMAIL": "#f39c12",
            "CVE": "#c0392b",
            "MITRE": "#8e44ad",
            "HASH": "#7f8c8d",
            "URL": "#16a085",
            "ASN": "#2980b9",
            "BTC": "#f1c40f",
            "PERSON": "#2ecc71",
            "ORG": "#3498db",
            "GPE": "#1abc9c",
            "LOC": "#27ae60",
            "DATE": "#95a5a6",
            "EVENT": "#d35400",
        }

        for e in self.entities:
            elements.append({
                "group": "nodes",
                "data": {
                    "id": e.id,
                    "label": e.label,
                    "value": e.value,
                    "count": e.count,
                    "colour": colour_map.get(e.label, "#bdc3c7"),
                },
            })

        for r in self.relationships:
            elements.append({
                "group": "edges",
                "data": {
                    "id": r.id,
                    "source": r.source_id,
                    "target": r.target_id,
                    "relation": r.relation,
                    "weight": r.weight,
                },
            })

        return {"elements": elements}


# ── spaCy singleton ───────────────────────────────────────────────────────────

_nlp = None
_nlp_lock = threading.Lock()
_SPACY_MODEL = "en_core_web_trf"   # best; fallback to en_core_web_sm if unavailable


def _get_nlp():
    global _nlp
    if _nlp is not None:
        return _nlp
    with _nlp_lock:
        if _nlp is not None:
            return _nlp
        try:
            import spacy
            try:
                _nlp = spacy.load(_SPACY_MODEL)
                logger.info("spaCy model loaded: %s", _SPACY_MODEL)
            except OSError:
                _nlp = spacy.load("en_core_web_sm")
                logger.warning("spaCy transformer model not found; using en_core_web_sm")
        except ImportError:
            logger.warning("spaCy not installed — NER will use regex-only mode")
            _nlp = None
    return _nlp


# ── Core extractor ────────────────────────────────────────────────────────────

def _entity_id(label: str, value: str) -> str:
    key = f"{label}:{value.lower().strip()}"
    return hashlib.md5(key.encode()).hexdigest()[:12]


def _regex_entities(text: str, source: str) -> dict[str, Entity]:
    """Extract OSINT-specific entities via regex. Returns id→Entity map."""
    found: dict[str, Entity] = {}

    def _add(label: str, value: str, **meta):
        eid = _entity_id(label, value)
        if eid in found:
            found[eid].count += 1
            if source not in found[eid].sources:
                found[eid].sources.append(source)
        else:
            found[eid] = Entity(id=eid, label=label, value=value, sources=[source], metadata=meta)

    # IPs — skip private
    for m in _RE_IPV4.finditer(text):
        if _is_public_ip(m.group()):
            _add("IP", m.group(), version=4)
    for m in _RE_IPV6.finditer(text):
        _add("IP", m.group(), version=6)

    # Domains — skip if it looks like a bare TLD or local host
    for m in _RE_DOMAIN.finditer(text):
        val = m.group().lower()
        if "." in val and not val.startswith("."):
            _add("DOMAIN", val)

    for m in _RE_EMAIL.finditer(text):
        _add("EMAIL", m.group().lower())

    for m in _RE_CVE.finditer(text):
        _add("CVE", m.group().upper())

    for m in _RE_MITRE.finditer(text):
        _add("MITRE", m.group().upper())

    for m in _RE_ASN.finditer(text):
        _add("ASN", m.group().upper())

    for m in _RE_URL.finditer(text):
        _add("URL", m.group())

    for m in _RE_BTC.finditer(text):
        _add("BTC", m.group())

    # Hashes — in length order; a SHA256 match contains both MD5 and SHA1 substrings
    sha256_spans = {m.span() for m in _RE_SHA256.finditer(text)}
    sha1_spans   = {m.span() for m in _RE_SHA1.finditer(text)}
    md5_spans    = {m.span() for m in _RE_MD5.finditer(text)}

    for m in _RE_SHA256.finditer(text):
        _add("HASH", m.group(), hash_type="sha256")

    for m in _RE_SHA1.finditer(text):
        if m.span() not in sha256_spans:
            _add("HASH", m.group(), hash_type="sha1")

    for m in _RE_MD5.finditer(text):
        if m.span() not in sha256_spans and m.span() not in sha1_spans:
            _add("HASH", m.group(), hash_type="md5")

    return found


def _spacy_entities(text: str, source: str, nlp) -> dict[str, Entity]:
    """Run spaCy NER, keep intelligence-relevant labels."""
    keep = {"PERSON", "ORG", "GPE", "LOC", "DATE", "TIME", "EVENT", "MONEY", "NORP"}
    found: dict[str, Entity] = {}

    # spaCy has a max doc length; chunk if text is very large
    chunk_size = 100_000
    chunks = [text[i:i+chunk_size] for i in range(0, len(text), chunk_size)]

    for chunk in chunks:
        doc = nlp(chunk)
        for ent in doc.ents:
            if ent.label_ not in keep:
                continue
            val = ent.text.strip()
            if len(val) < 2:
                continue
            eid = _entity_id(ent.label_, val)
            if eid in found:
                found[eid].count += 1
                if source not in found[eid].sources:
                    found[eid].sources.append(source)
            else:
                found[eid] = Entity(
                    id=eid,
                    label=ent.label_,
                    value=val,
                    sources=[source],
                )
    return found


def _build_relationships(
    entities: dict[str, Entity],
    text: str,
    sentence_window: int = 150,
) -> list[Relationship]:
    """
    Co-occurrence within a sliding sentence window.
    Stronger weight when entities share the same named sentence.
    """
    if len(entities) < 2:
        return []

    entity_positions: dict[str, list[int]] = defaultdict(list)
    for eid, ent in entities.items():
        # Find all positions of this entity's value in text
        escaped = re.escape(ent.value)
        for m in re.finditer(escaped, text, re.IGNORECASE):
            entity_positions[eid].append(m.start())

    rel_map: dict[str, Relationship] = {}

    eids = list(entities.keys())
    for i, a_id in enumerate(eids):
        for b_id in eids[i+1:]:
            if not entity_positions[a_id] or not entity_positions[b_id]:
                continue
            # Check if any pair of positions is within window
            close = False
            min_dist = float("inf")
            for pa in entity_positions[a_id]:
                for pb in entity_positions[b_id]:
                    d = abs(pa - pb)
                    if d < min_dist:
                        min_dist = d
                    if d <= sentence_window:
                        close = True
                        break
                if close:
                    break

            if not close:
                continue

            weight = max(0.1, 1.0 - min_dist / (sentence_window * 4))
            rel_id = f"{a_id}__{b_id}"
            if rel_id not in rel_map:
                # Snippet around the co-occurrence
                pos = entity_positions[a_id][0]
                snippet = text[max(0, pos-50):pos+80].replace("\n", " ")
                rel_map[rel_id] = Relationship(
                    source_id=a_id,
                    target_id=b_id,
                    relation="co-occurs",
                    weight=round(weight, 3),
                    evidence=[snippet],
                )
            else:
                rel_map[rel_id].weight = min(1.0, rel_map[rel_id].weight + 0.1)

    return list(rel_map.values())


# ── Public API ────────────────────────────────────────────────────────────────

def extract_entities(
    text: str,
    source: str = "unknown",
    use_spacy: bool = True,
    relationship_window: int = 150,
) -> ExtractionResult:
    """
    Extract entities and relationships from text.

    Args:
        text:               Raw text (tool result, document, report).
        source:             Label for traceability (tool name, filename, etc.).
        use_spacy:          Run spaCy NER in addition to regex. Auto-disabled
                            if spaCy is not installed.
        relationship_window: Character window for co-occurrence relationships.

    Returns:
        ExtractionResult with entities, relationships, and export helpers.
    """
    if not text or not text.strip():
        return ExtractionResult(entities=[], relationships=[], entity_count=0, relationship_count=0)

    # Regex entities (always)
    all_entities = _regex_entities(text, source)

    # spaCy NER (optional)
    if use_spacy:
        nlp = _get_nlp()
        if nlp is not None:
            spacy_ents = _spacy_entities(text, source, nlp)
            # Merge — regex wins on conflicts (more precise for OSINT IOCs)
            for eid, ent in spacy_ents.items():
                if eid not in all_entities:
                    all_entities[eid] = ent
                else:
                    all_entities[eid].count += ent.count

    # Relationships
    rels = _build_relationships(all_entities, text, sentence_window=relationship_window)

    entity_list = sorted(all_entities.values(), key=lambda e: -e.count)
    return ExtractionResult(
        entities=entity_list,
        relationships=rels,
        entity_count=len(entity_list),
        relationship_count=len(rels),
    )


def extract_from_tool_results(
    tool_results: list[dict],
    relationship_window: int = 150,
) -> ExtractionResult:
    """
    Extract entities across multiple tool results, merging into one graph.

    Args:
        tool_results: List of ToolResult-like dicts with 'source' and 'hits'.
        relationship_window: Co-occurrence window in characters.
    """
    merged_entities: dict[str, Entity] = {}
    all_text_by_source: list[tuple[str, str]] = []

    for result in tool_results:
        source = result.get("source", "unknown")
        text_parts: list[str] = []

        for hit in result.get("hits", []):
            parts = [
                hit.get("entity", ""),
                hit.get("summary", ""),
                hit.get("title", ""),
            ]
            text_parts.append(" ".join(p for p in parts if p))

        combined = "\n".join(text_parts)
        if combined.strip():
            all_text_by_source.append((source, combined))

    # Extract per source, then merge
    for source, text in all_text_by_source:
        result = extract_entities(text, source=source, relationship_window=relationship_window)
        for eid, ent in {e.id: e for e in result.entities}.items():
            if eid in merged_entities:
                merged_entities[eid].count += ent.count
                for s in ent.sources:
                    if s not in merged_entities[eid].sources:
                        merged_entities[eid].sources.append(s)
            else:
                merged_entities[eid] = ent

    # Build relationships on merged full text
    full_text = "\n\n".join(t for _, t in all_text_by_source)
    rels = _build_relationships(merged_entities, full_text, sentence_window=relationship_window)

    entity_list = sorted(merged_entities.values(), key=lambda e: -e.count)
    return ExtractionResult(
        entities=entity_list,
        relationships=rels,
        entity_count=len(entity_list),
        relationship_count=len(rels),
    )
