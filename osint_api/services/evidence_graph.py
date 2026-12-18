"""
EvidenceStateGraph
==================
Replaces the flat list[EvidenceHit] with a structured graph that tracks:

  Nodes
  -----
  - Claim      : an atomic factual assertion (e.g. "Born 1946-06-14")
  - Source     : an information source (tool name + URL)
  - Entity     : a named entity appearing in evidence (person, org, location…)

  Edges
  -----
  - SUPPORTS        : Source → Claim  (source confirms the claim)
  - CONTRADICTS     : Source → Claim  (source disputes the claim)
  - DERIVED_FROM    : Source → Source (one source copied another)
  - MENTIONS        : Claim → Entity  (claim references an entity)

The graph exposes:
  - Per-claim evidence status (Supported / Contradicted / Unresolved / Unsupported)
  - Computed confidence based on independent corroborating sources
  - Conflict detection between sources
  - Source independence scoring (penalises copied/derived sources)
  - Evidence sufficiency score Q for the whole investigation
  - Serialisation to dict for JSON responses and RAG ingestion

Scientific motivation
---------------------
Hardcoded confidence scores (0.82, 0.65 …) are assignment labels, not
calibrated uncertainty estimates. This class replaces them with:

  confidence(claim) = f(independent_support_count, conflict_count, source_diversity)

Three sources reporting the same fact do NOT triple the confidence if they all
copied the same original article. Source independence is modelled explicitly
via DERIVED_FROM edges, which reduce the effective corroboration count.

This design directly implements the supervisor's recommendation:
  "Your architecture needs to model source relationships, provenance and
   information dependency."
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from osint_api.schemas import EvidenceHit, ToolResult
from osint_api.services.source_families import get_family, get_paper_family


# ── Enumerations ──────────────────────────────────────────────────────────────

class EvidenceStatus(str, Enum):
    SUPPORTED    = "Supported"      # ≥1 independent source confirms, no contradictions
    CONTRADICTED = "Contradicted"   # ≥1 source confirms AND ≥1 source disputes
    UNRESOLVED   = "Unresolved"     # only 1 source; could not independently corroborate
    UNSUPPORTED  = "Unsupported"    # no source confirms the claim at all


class EdgeType(str, Enum):
    SUPPORTS     = "SUPPORTS"
    CONTRADICTS  = "CONTRADICTS"
    DERIVED_FROM = "DERIVED_FROM"
    MENTIONS     = "MENTIONS"


# Configuration of the batch runs reported in the paper (Table 7): source-level
# counting, group-level contradiction rule, similarity-only merging, aggregator
# exclusion. The defaults of EvidenceStateGraph are the paper's specified design.
# Pass **LEGACY_BATCH_CONFIG to reproduce the reported runs.
LEGACY_BATCH_CONFIG: dict[str, Any] = {
    "independence_rule": "source",
    "contradiction_mode": "group",
    "compat_guard": False,
    "aggregator_rule": True,
}


# ── Node dataclasses ──────────────────────────────────────────────────────────

@dataclass
class SourceNode:
    source_id: str          # unique: tool_name + url hash
    tool_name: str          # e.g. "wikipedia", "wikidata"
    url: str | None
    retrieved_at: str       # ISO-8601 UTC
    raw_confidence: float   # original confidence from the tool (kept for audit)
    # Set of source_ids this source is known to have copied from
    derived_from: set[str] = field(default_factory=set)
    # Paper Definition 1: the target, the tool summary (hit summaries joined by
    # newlines, the string that claim source_span offsets refer to) and metadata
    target: str = ""
    summary: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_primary(self) -> bool:
        return len(self.derived_from) == 0

    @property
    def upstream_url(self) -> str | None:
        """Address of the document the summary reports, when the tool returns one."""
        return self.url


@dataclass
class ClaimNode:
    claim_id: str           # deterministic hash of (entity + claim_text)
    entity: str             # the entity the claim is about
    claim_text: str         # the atomic factual assertion
    claim_type: str         # "identity", "location", "employment", "date", "relationship", …
    # Populated by the graph
    supporting_sources: list[str] = field(default_factory=list)   # source_ids
    contradicting_sources: list[str] = field(default_factory=list)
    status: EvidenceStatus = EvidenceStatus.UNSUPPORTED
    confidence: float = 0.0
    conflict_note: str | None = None
    # (source_id, start, end): character offsets of the claim text in the
    # summary of the source that produced it; one triple per producing source,
    # all triples kept when claims are merged
    source_span: list[tuple[str, int, int]] = field(default_factory=list)


@dataclass
class EntityNode:
    entity_id: str
    label: str              # canonical name
    entity_type: str        # person, org, location, url, email …
    aliases: set[str] = field(default_factory=set)
    mention_count: int = 0


# ── Known source relationships ─────────────────────────────────────────────────
# If tool B is known to aggregate from tool A, hits from B are marked DERIVED_FROM A.
# Extend this map as you discover copying relationships in practice.

_KNOWN_DERIVED: dict[str, list[str]] = {
    # wikidata is a primary source; wikipedia often mirrors wikidata structured data
    "wikipedia": ["wikidata"],
    # aggregate news sources that re-publish wire copy
    "gnews":     ["news", "worldnews"],
    "thenewsapi":["news"],
    # opensanctions aggregates OFAC and other sanction lists
    "opensanctions": ["ofac_sanctions"],
}

# Domain suffixes that strongly suggest a news aggregator copying original reporting
_AGGREGATOR_DOMAINS = {
    "biztoc.com", "allsides.com", "ground.news", "flipboard.com",
}


# ── Helper functions ──────────────────────────────────────────────────────────

def _make_id(*parts: str) -> str:
    return hashlib.md5("|".join(parts).encode()).hexdigest()[:12]


def _claim_type_from_text(text: str) -> str:
    t = text.lower()
    if any(w in t for w in ["born", "birth", "dob", "date of birth"]):
        return "date_birth"
    if any(w in t for w in ["president", "ceo", "director", "role", "title", "position", "officer"]):
        return "employment"
    if any(w in t for w in ["live", "located", "city", "country", "address", "resides"]):
        return "location"
    if any(w in t for w in ["married", "spouse", "son", "daughter", "father", "mother", "sibling"]):
        return "relationship"
    if any(w in t for w in ["email", "@"]):
        return "contact_email"
    if any(w in t for w in ["phone", "tel", "+1", "+44", "+55"]):
        return "contact_phone"
    if any(w in t for w in ["sanction", "ofac", "designated"]):
        return "sanction"
    if any(w in t for w in ["breach", "leak", "password", "exposed"]):
        return "breach"
    if any(w in t for w in ["company", "organisation", "organization", "ltd", "llc", "incorporated"]):
        return "corporate"
    return "general"


_SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+|(?<=\.)\s*\|")


def _extract_atomic_claims_with_spans(
    hit: EvidenceHit,
) -> list[tuple[str, str, tuple[int, int] | None]]:
    """
    Break a hit's summary into atomic (claim_text, claim_type, span) triples.

    span = (start, end) are character offsets of claim_text in hit.summary, or
    None for a claim that does not come from the summary (the hit title).
    """
    claims: list[tuple[str, str, tuple[int, int] | None]] = []
    summary = hit.summary
    text = summary.strip()
    if not text:
        return claims
    lead = len(summary) - len(summary.lstrip())

    # Split on sentence boundaries, keeping each piece's offset
    pieces: list[tuple[str, int]] = []
    previous = 0
    for m in _SENTENCE_BREAK.finditer(text):
        pieces.append((text[previous:m.start()], previous))
        previous = m.end()
    pieces.append((text[previous:], previous))

    for piece, piece_start in pieces:
        sentence = piece.strip().rstrip("|").strip()
        if len(sentence) < 10:
            continue
        start = lead + piece_start + (len(piece) - len(piece.lstrip()))
        span = (start, start + len(sentence))
        if summary[span[0]:span[1]] != sentence:
            span = None
        claims.append((sentence, _claim_type_from_text(sentence), span))

    # Also treat the hit title as a claim if it carries information
    if hit.title and len(hit.title) > 10 and hit.title != hit.entity:
        claims.append((hit.title, _claim_type_from_text(hit.title), None))

    return claims


def _extract_atomic_claims(hit: EvidenceHit, source_id: str) -> list[tuple[str, str]]:
    """Break a hit's summary into atomic (claim_text, claim_type) pairs."""
    return [(text, ctype) for text, ctype, _ in _extract_atomic_claims_with_spans(hit)]


def _is_aggregator_url(url: str | None) -> bool:
    if not url:
        return False
    for domain in _AGGREGATOR_DOMAINS:
        if domain in url:
            return True
    return False


# ── Main class ────────────────────────────────────────────────────────────────

class EvidenceStateGraph:
    """
    Structured evidence graph for a single OSINT investigation.

    Lifecycle
    ---------
    1. Build from tool results:   graph = EvidenceStateGraph.from_tool_results(target, results)
    2. Query state:               graph.get_claim_status(claim_id)
    3. Detect conflicts:          graph.conflicts()
    4. Get sufficiency score:     graph.sufficiency_score()
    5. Identify gaps:             graph.unresolved_claims()
    6. Serialise:                 graph.to_dict()
    """

    def __init__(
        self,
        target: str,
        target_type: str,
        objective: str = "",
        independence_rule: str = "family",
        contradiction_mode: str = "pairwise",
        compat_guard: bool = True,
        aggregator_rule: bool = False,
        family_scheme: str = "fine",
    ) -> None:
        if family_scheme not in {"fine", "paper"}:
            raise ValueError(f"family_scheme must be 'fine' or 'paper', got {family_scheme!r}")
        # "fine": TOOL_FAMILIES map of the code; "paper": six families of Section 3.1
        self.family_scheme = family_scheme
        if independence_rule not in {"family", "source"}:
            raise ValueError(f"independence_rule must be 'family' or 'source', got {independence_rule!r}")
        if contradiction_mode not in {"pairwise", "group"}:
            raise ValueError(f"contradiction_mode must be 'pairwise' or 'group', got {contradiction_mode!r}")
        self.target = target
        self.target_type = target_type
        self.objective = objective
        self.created_at = datetime.now(timezone.utc).isoformat()
        # "family": SUPPORTED requires ≥2 distinct source families (paper rule)
        # "source": SUPPORTED requires ≥2 independent sources (legacy rule)
        self.independence_rule = independence_rule
        # "pairwise": paper §4.1 detector (year of birth, disjoint year sets)
        # "group":    detector of the reported batch runs (any two distinct years)
        self.contradiction_mode = contradiction_mode
        # Paper Algorithm 1 compatibility guard in claim normalisation
        self.compat_guard = compat_guard
        # False (paper Eq. 1): only recorded DERIVED_FROM edges exclude a supporter.
        # True (reported batch runs): a source on an aggregator domain is also excluded.
        self.aggregator_rule = aggregator_rule

        self.sources:  dict[str, SourceNode]  = {}
        self.claims:   dict[str, ClaimNode]   = {}
        self.entities: dict[str, EntityNode]  = {}

        # edge lists: (from_id, to_id, edge_type, metadata)
        self._edges: list[tuple[str, str, EdgeType, dict]] = []

    # ── Construction ──────────────────────────────────────────────────────────

    @classmethod
    def from_tool_results(
        cls,
        target: str,
        target_type: str,
        tool_results: list[ToolResult],
        objective: str = "",
        _skip_normalisation: bool = False,
        independence_rule: str = "family",
        contradiction_mode: str = "pairwise",
        compat_guard: bool = True,
        aggregator_rule: bool = False,
        family_scheme: str = "fine",
    ) -> "EvidenceStateGraph":
        graph = cls(
            target, target_type, objective,
            family_scheme=family_scheme,
            independence_rule=independence_rule,
            contradiction_mode=contradiction_mode,
            compat_guard=compat_guard,
            aggregator_rule=aggregator_rule,
        )
        graph._skip_normalisation = _skip_normalisation
        for tr in tool_results:
            if tr.success and tr.hits:
                for hit in tr.hits:
                    graph.add_hit(tr.source, hit)
        graph._resolve_all_claims()
        return graph

    def add_hit(self, tool_name: str, hit: EvidenceHit) -> None:
        """Ingest one EvidenceHit: register its source, extract claims, add edges."""
        # 1. Register source node
        source_id = _make_id(tool_name, hit.source_url or "", hit.entity)
        if source_id not in self.sources:
            derived = set()
            for derived_tool in _KNOWN_DERIVED.get(tool_name, []):
                # mark as derived from any source registered from that tool
                for sid, snode in self.sources.items():
                    if snode.tool_name == derived_tool:
                        derived.add(sid)
            if _is_aggregator_url(hit.source_url):
                # Aggregator domain — flag as potentially derived
                # We don't know the original, but mark independence as reduced
                derived.add("__aggregator__")

            self.sources[source_id] = SourceNode(
                source_id=source_id,
                tool_name=tool_name,
                url=hit.source_url,
                retrieved_at=hit.timestamp or datetime.now(timezone.utc).isoformat(),
                raw_confidence=hit.confidence,
                derived_from=derived,
                target=self.target,
                metadata={
                    "entity": hit.entity,
                    "entity_type": hit.entity_type,
                    "title": hit.title,
                },
            )

        # Append this hit's summary to the source summary; claim spans are
        # offsets into that string
        source = self.sources[source_id]
        base = len(source.summary)
        if base:
            source.summary += "\n"
            base += 1
        source.summary += hit.summary

        # 2. Register entity node
        entity_id = _make_id(hit.entity_type, hit.entity.lower())
        if entity_id not in self.entities:
            self.entities[entity_id] = EntityNode(
                entity_id=entity_id,
                label=hit.entity,
                entity_type=hit.entity_type,
            )
        self.entities[entity_id].mention_count += 1

        # 3. Extract atomic claims and add SUPPORTS edges
        atomic = _extract_atomic_claims_with_spans(hit)
        for claim_text, claim_type, span in atomic:
            claim_id = _make_id(hit.entity, claim_text[:80])
            if claim_id not in self.claims:
                self.claims[claim_id] = ClaimNode(
                    claim_id=claim_id,
                    entity=hit.entity,
                    claim_text=claim_text,
                    claim_type=claim_type,
                )
            # Add SUPPORTS edge: source → claim
            self._edges.append((source_id, claim_id, EdgeType.SUPPORTS, {}))
            self.claims[claim_id].supporting_sources.append(source_id)
            if span is not None:
                triple = (source_id, base + span[0], base + span[1])
                if triple not in self.claims[claim_id].source_span:
                    self.claims[claim_id].source_span.append(triple)

            # 4. Add MENTIONS edge: claim → entity
            self._edges.append((claim_id, entity_id, EdgeType.MENTIONS, {}))

    def add_derived_from(self, child_source_id: str, parent_source_id: str) -> None:
        """Manually register that child_source copied from parent_source."""
        if child_source_id in self.sources and parent_source_id in self.sources:
            self.sources[child_source_id].derived_from.add(parent_source_id)
            self._edges.append(
                (child_source_id, parent_source_id, EdgeType.DERIVED_FROM, {})
            )

    def add_contradiction(
        self,
        source_id: str,
        claim_id: str,
        note: str = "",
    ) -> None:
        """Register that source_id contradicts claim_id."""
        if source_id in self.sources and claim_id in self.claims:
            self._edges.append(
                (source_id, claim_id, EdgeType.CONTRADICTS, {"note": note})
            )
            self.claims[claim_id].contradicting_sources.append(source_id)
            self._resolve_claim(claim_id)

    # ── Confidence computation ─────────────────────────────────────────────────

    def _independent_families(self, claim_id: str) -> set[str]:
        """
        Return the set of distinct source families that independently support
        a claim (paper §3.3 family-independence rule).

        A source contributes its family ONLY IF none of its DERIVED_FROM
        parents also support this claim (DERIVED_FROM filter).
        """
        claim = self.claims.get(claim_id)
        if not claim:
            return set()

        supporting_ids = set(claim.supporting_sources)
        families: set[str] = set()
        for sid in supporting_ids:
            source = self.sources.get(sid)
            if not source:
                continue
            # Paper Eq. (1): a supporter is excluded exactly when it is recorded as
            # derived from another supporter of the same claim
            parents_also_support = supporting_ids & source.derived_from
            if parents_also_support:
                continue
            if self.aggregator_rule and "__aggregator__" in source.derived_from:
                continue
            families.add(
                get_paper_family(source.tool_name) if self.family_scheme == "paper"
                else get_family(source.tool_name)
            )
        return families

    def _independent_support_count(self, claim_id: str) -> int:
        """
        Count how many INDEPENDENT sources support a claim.
        Sources that are known derivatives of other supporting sources
        are not counted as independent corroboration.
        """
        claim = self.claims.get(claim_id)
        if not claim:
            return 0

        supporting_ids = set(claim.supporting_sources)
        independent = 0
        for sid in supporting_ids:
            source = self.sources.get(sid)
            if not source:
                continue
            # A source is independent if none of its parents are also supporting this claim
            parents_also_support = supporting_ids & source.derived_from
            if parents_also_support:
                continue
            if self.aggregator_rule and "__aggregator__" in source.derived_from:
                continue
            independent += 1
        return independent

    def _compute_confidence(self, claim_id: str) -> float:
        """
        Compute calibrated confidence for a claim.

        Formula:
          base = min(independent_support_count / 3.0, 1.0)
          penalty = 0.3 * min(conflict_count, 2)
          source_diversity_bonus = 0.1 if sources span ≥2 different tool_names
          confidence = clamp(base - penalty + source_diversity_bonus, 0.05, 0.95)

        This replaces hardcoded per-tool constants with a computed estimate
        grounded in source independence and cross-tool corroboration.
        """
        claim = self.claims.get(claim_id)
        if not claim:
            return 0.0

        indep = self._independent_support_count(claim_id)
        conflict_count = len(set(claim.contradicting_sources))

        # Base confidence rises with independent corroboration (saturates at 3+ sources)
        base = min(indep / 3.0, 1.0)

        # Conflict penalty
        penalty = 0.3 * min(conflict_count, 2)

        # Diversity bonus: at least 2 distinct tool_names among supporting sources
        tool_names = {
            self.sources[sid].tool_name
            for sid in claim.supporting_sources
            if sid in self.sources
        }
        diversity_bonus = 0.10 if len(tool_names) >= 2 else 0.0

        confidence = max(0.05, min(0.95, base - penalty + diversity_bonus))
        return round(confidence, 3)

    # ── Conflict detection ─────────────────────────────────────────────────────

    def _detect_contradictions(self) -> None:
        if self.contradiction_mode == "group":
            self._detect_contradictions_group()
        else:
            self._detect_contradictions_pairwise()

    def _detect_contradictions_pairwise(self) -> None:
        """
        Paper §4.1 pairwise detector. Within a group of equal (lower-cased
        entity, claim_type), two claims a and b contradict each other iff both
        are date_birth claims, both state at least one four-digit year, and
        their year sets are disjoint. Every incompatible pair adds Sup(b) to
        Con(a) and Sup(a) to Con(b). Other types are multi-valued (several
        posts, addresses, e-mail addresses) and are never marked.
        """
        groups: dict[tuple[str, str], list[str]] = defaultdict(list)
        for cid, claim in self.claims.items():
            if claim.claim_type == "date_birth":
                groups[(claim.entity.lower(), claim.claim_type)].append(cid)

        for (_entity, ctype), claim_ids in groups.items():
            years = {
                cid: set(re.findall(r"\b(?:19|20)\d{2}\b", self.claims[cid].claim_text))
                for cid in claim_ids
            }
            for i, a in enumerate(claim_ids):
                for b in claim_ids[i + 1:]:
                    ya, yb = years[a], years[b]
                    if not ya or not yb or (ya & yb):
                        continue
                    note = f"Incompatible years of birth: {', '.join(sorted(ya))} vs {', '.join(sorted(yb))}"
                    for x, y in ((a, b), (b, a)):
                        claim_x = self.claims[x]
                        claim_x.conflict_note = note
                        for sid in self.claims[y].supporting_sources:
                            if sid not in claim_x.contradicting_sources:
                                claim_x.contradicting_sources.append(sid)

    def _detect_contradictions_group(self) -> None:
        """
        Group-level detector used in the reported batch runs (paper Table 7).
        Auto-detect contradictions between claims of the same type for the same entity.
        Example: two sources give different birth years for the same person.
        """
        # Group claims by (entity, claim_type)
        groups: dict[tuple[str, str], list[str]] = defaultdict(list)
        for cid, claim in self.claims.items():
            groups[(claim.entity.lower(), claim.claim_type)].append(cid)

        for (entity, ctype), claim_ids in groups.items():
            if len(claim_ids) < 2 or ctype not in (
                "date_birth", "employment", "location", "contact_email", "contact_phone"
            ):
                continue

            # Extract year / key value from each claim for comparison
            values: dict[str, str] = {}
            for cid in claim_ids:
                text = self.claims[cid].claim_text
                years = re.findall(r"\b(?:19|20)\d{2}\b", text)
                if years:
                    values[cid] = years[0]

            # If two claims of the same type have different key values → contradiction
            unique_values = set(values.values())
            if len(unique_values) > 1:
                for cid in claim_ids:
                    if cid in values:
                        self.claims[cid].conflict_note = (
                            f"Multiple conflicting values found for {ctype}: "
                            + ", ".join(sorted(unique_values))
                        )
                        # Mark all supporting sources of other claims as contradicting this one
                        other_claims = [c for c in claim_ids if c != cid]
                        for other_cid in other_claims:
                            for sid in self.claims[other_cid].supporting_sources:
                                if sid not in self.claims[cid].contradicting_sources:
                                    self.claims[cid].contradicting_sources.append(sid)

    def _resolve_claim(self, claim_id: str) -> None:
        """Set status and confidence for one claim.

        independence_rule == "family"  (default, paper §3.3):
            SUPPORTED requires ≥2 distinct source families with no DERIVED_FROM
            ancestor also supporting the claim.
        independence_rule == "source"  (legacy/ablation):
            SUPPORTED requires ≥2 independent sources (original behaviour).

        Status precedence (both rules):
            CONTRADICTED  >  SUPPORTED  >  UNRESOLVED  >  UNSUPPORTED
        """
        claim = self.claims.get(claim_id)
        if not claim:
            return

        conflict = len(set(claim.contradicting_sources))
        confidence = self._compute_confidence(claim_id)
        claim.confidence = confidence

        if len(claim.supporting_sources) == 0:
            claim.status = EvidenceStatus.UNSUPPORTED
            return

        if conflict > 0:
            claim.status = EvidenceStatus.CONTRADICTED
            return

        if self.independence_rule == "family":
            families = self._independent_families(claim_id)
            if len(families) >= 2:
                claim.status = EvidenceStatus.SUPPORTED
            else:
                claim.status = EvidenceStatus.UNRESOLVED
        else:
            indep = self._independent_support_count(claim_id)
            if indep >= 2:
                claim.status = EvidenceStatus.SUPPORTED
            else:
                claim.status = EvidenceStatus.UNRESOLVED

    def _resolve_all_claims(self) -> None:
        # Phase 3: semantic deduplication before resolution
        if getattr(self, "_skip_normalisation", False):
            self._normalisation_stats = {"merged_total": 0, "groups_processed": 0, "groups_with_merges": 0, "guard_blocked": 0}
            self._raw_claims_snapshot = None
        else:
            # Snapshot raw claims BEFORE normalisation (for ablation studies)
            self._raw_claims_snapshot = [
                {
                    "claim_id":   c.claim_id,
                    "entity":     c.entity,
                    "claim_type": c.claim_type,
                    "claim_text": c.claim_text,
                    "supporting_sources": list(c.supporting_sources),
                    "contradicting_sources": list(c.contradicting_sources),
                    "source_span": [list(t) for t in c.source_span],
                }
                for c in self.claims.values()
            ]
            try:
                from osint_api.services.claim_normaliser import get_normaliser
                stats = get_normaliser(compat_guard=self.compat_guard).normalise(self)
                self._normalisation_stats = stats
            except Exception:
                self._normalisation_stats = {"merged_total": 0, "groups_processed": 0, "groups_with_merges": 0, "guard_blocked": 0}

        self._detect_contradictions()
        for claim_id in list(self.claims):
            self._resolve_claim(claim_id)

    # ── Query interface ────────────────────────────────────────────────────────

    def get_claim_status(self, claim_id: str) -> EvidenceStatus | None:
        claim = self.claims.get(claim_id)
        return claim.status if claim else None

    def claims_by_status(self, status: EvidenceStatus) -> list[ClaimNode]:
        return [c for c in self.claims.values() if c.status == status]

    def supported_claims(self)    -> list[ClaimNode]: return self.claims_by_status(EvidenceStatus.SUPPORTED)
    def contradicted_claims(self) -> list[ClaimNode]: return self.claims_by_status(EvidenceStatus.CONTRADICTED)
    def unresolved_claims(self)   -> list[ClaimNode]: return self.claims_by_status(EvidenceStatus.UNRESOLVED)
    def unsupported_claims(self)  -> list[ClaimNode]: return self.claims_by_status(EvidenceStatus.UNSUPPORTED)

    def conflicts(self) -> list[dict[str, Any]]:
        """Return all detected conflicts with supporting detail."""
        result = []
        for claim in self.contradicted_claims():
            support_tools = [
                self.sources[sid].tool_name
                for sid in claim.supporting_sources
                if sid in self.sources
            ]
            contra_tools = [
                self.sources[sid].tool_name
                for sid in claim.contradicting_sources
                if sid in self.sources
            ]
            result.append({
                "claim_id":          claim.claim_id,
                "entity":            claim.entity,
                "claim_text":        claim.claim_text,
                "claim_type":        claim.claim_type,
                "supporting_tools":  support_tools,
                "contradicting_tools": contra_tools,
                "conflict_note":     claim.conflict_note,
                "confidence":        claim.confidence,
            })
        return result

    # ── Evidence sufficiency score Q ──────────────────────────────────────────

    def sufficiency_score(self) -> float:
        """
        Evidence quality score Q ∈ [0, 1] for the whole investigation.

        Q = (supported_weight - contradiction_penalty - gap_penalty) / total_weight

        This operationalises the formula from the supervisor's feedback:
          a* = argmax_a  E[ΔQ | a] / C(a)
        The adaptive controller will use ΔQ to decide the next tool to run.

        Returns:
          0.0 — no evidence at all
          1.0 — all claims independently supported, no contradictions
        """
        if not self.claims:
            return 0.0

        total = len(self.claims)
        supported    = len(self.supported_claims())
        contradicted = len(self.contradicted_claims())
        unresolved   = len(self.unresolved_claims())
        unsupported  = len(self.unsupported_claims())

        # Each claim's contribution to Q:
        #   Supported    = 1.0  (independently corroborated, no conflict)
        #   Unresolved   = 0.5  (single source — exists but unconfirmed, not wrong)
        #   Contradicted = 0.0  (conflicting sources — no net contribution)
        #   Unsupported  = 0.0  (no source at all)
        #
        # Contradiction penalty applied on top: each contradicted claim subtracts
        # an additional 0.2 to signal active conflict (not just absence of evidence).
        numerator = (supported * 1.0) + (unresolved * 0.5) - (contradicted * 0.2)
        Q = max(0.0, numerator / total)
        return round(min(Q, 1.0), 3)

    def evidence_gaps(self) -> dict[str, Any]:
        """
        Identify what the investigation still needs.
        Used by the adaptive controller to decide the next tool call.
        """
        unresolved = self.unresolved_claims()
        contradicted = self.contradicted_claims()
        uncovered_types = {c.claim_type for c in unresolved}
        conflict_types  = {c.claim_type for c in contradicted}

        # Tools that have NOT yet been run (source node tool_names already seen)
        tools_used = {s.tool_name for s in self.sources.values()}

        return {
            "sufficiency_score": self.sufficiency_score(),
            "total_claims":      len(self.claims),
            "supported":         len(self.supported_claims()),
            "contradicted":      len(contradicted),
            "unresolved":        len(unresolved),
            "unsupported":       len(self.unsupported_claims()),
            "claim_types_needing_evidence": sorted(uncovered_types),
            "claim_types_with_conflicts":   sorted(conflict_types),
            "tools_used":        sorted(tools_used),
            "source_count":      len(self.sources),
            "independent_source_count": sum(
                1 for s in self.sources.values() if s.is_primary
            ),
        }

    # ── Report formatting ─────────────────────────────────────────────────────

    def to_evidence_lines(self) -> list[str]:
        """
        Produce evidence lines compatible with the existing orchestrator prompt format,
        but enriched with per-claim status tags.
        Replaces orchestrator._evidence_lines().
        """
        lines: list[str] = []
        seen: set[str] = set()

        # Group claims by entity for readability
        by_entity: dict[str, list[ClaimNode]] = defaultdict(list)
        for claim in self.claims.values():
            by_entity[claim.entity].append(claim)

        for entity, claims in by_entity.items():
            for claim in claims:
                key = claim.claim_id
                if key in seen:
                    continue
                seen.add(key)

                tool_names = sorted({
                    self.sources[sid].tool_name
                    for sid in claim.supporting_sources
                    if sid in self.sources
                })
                source_str = ", ".join(tool_names) if tool_names else "unknown"
                url = ""
                for sid in claim.supporting_sources:
                    if sid in self.sources and self.sources[sid].url:
                        url = f" | URL: {self.sources[sid].url}"
                        break

                lines.append(
                    f"Source: {source_str} | Entity: {entity}"
                    f" | Status: {claim.status.value}"
                    f" | Confidence: {claim.confidence:.2f}"
                    f" | Claim: {claim.claim_text[:120]}"
                    + url
                )

        # Append conflict summary lines
        for conflict in self.conflicts():
            lines.append(
                f"[CONFLICT] Entity: {conflict['entity']}"
                f" | Type: {conflict['claim_type']}"
                f" | Supported by: {', '.join(conflict['supporting_tools'])}"
                f" | Contradicted by: {', '.join(conflict['contradicting_tools'])}"
                f" | Note: {conflict['conflict_note'] or 'Values differ between sources'}"
            )

        return lines

    def to_report_block(self) -> str:
        """
        Human-readable evidence status block for inclusion in the final report.
        """
        gaps = self.evidence_gaps()
        lines = [
            f"Evidence State (Q={gaps['sufficiency_score']:.2f}): "
            f"{gaps['supported']} supported, "
            f"{gaps['contradicted']} contradicted, "
            f"{gaps['unresolved']} unresolved, "
            f"{gaps['unsupported']} unsupported "
            f"across {gaps['total_claims']} claims from "
            f"{gaps['independent_source_count']} independent sources.",
        ]

        if self.contradicted_claims():
            lines.append("\nCONFLICTS DETECTED:")
            for c in self.contradicted_claims():
                lines.append(f"  ⚠ {c.entity}: {c.claim_text[:100]} — {c.conflict_note or 'contradicted'}")

        norm = getattr(self, "_normalisation_stats", None)
        if norm and norm.get("merged_total", 0) > 0:
            lines.append(
                f"\nSemantic deduplication: merged {norm['merged_total']} duplicate claims "
                f"across {norm['groups_with_merges']} groups."
            )

        if gaps["sufficiency_score"] < 0.4:
            lines.append(
                f"\nLOW EVIDENCE QUALITY (Q={gaps['sufficiency_score']:.2f}): "
                "Claims requiring further investigation: "
                + ", ".join(gaps["claim_types_needing_evidence"][:5])
            )

        return "\n".join(lines)

    # ── Serialisation ─────────────────────────────────────────────────────────

    def to_dict(self) -> dict[str, Any]:
        return {
            "target":            self.target,
            "target_type":       self.target_type,
            "objective":         self.objective,
            "created_at":        self.created_at,
            "independence_rule": self.independence_rule,
            "contradiction_mode": self.contradiction_mode,
            "compat_guard":      self.compat_guard,
            "aggregator_rule":   self.aggregator_rule,
            "summary":      self.evidence_gaps(),
            "claims": [
                {
                    "claim_id":    c.claim_id,
                    "entity":      c.entity,
                    "claim_text":  c.claim_text,
                    "claim_type":  c.claim_type,
                    "status":      c.status.value,
                    "confidence":  c.confidence,
                    "supporting_sources": [
                        {
                            "tool": self.sources[sid].tool_name,
                            "url":  self.sources[sid].url,
                            "independent": self.sources[sid].is_primary,
                        }
                        for sid in c.supporting_sources if sid in self.sources
                    ],
                    "contradicting_sources": [
                        {
                            "tool": self.sources[sid].tool_name,
                            "url":  self.sources[sid].url,
                        }
                        for sid in c.contradicting_sources if sid in self.sources
                    ],
                    "conflict_note": c.conflict_note,
                    "source_span": [
                        {"source_id": sid, "start": start, "end": end}
                        for sid, start, end in c.source_span
                    ],
                }
                for c in self.claims.values()
            ],
            "entities": [
                {
                    "entity_id":    e.entity_id,
                    "label":        e.label,
                    "entity_type":  e.entity_type,
                    "aliases":      sorted(e.aliases),
                    "mention_count": e.mention_count,
                }
                for e in self.entities.values()
            ],
            "sources": [
                {
                    "source_id":    s.source_id,
                    "tool_name":    s.tool_name,
                    "url":          s.url,
                    "upstream_url": s.upstream_url,
                    "target":       s.target,
                    "retrieved_at": s.retrieved_at,
                    "raw_confidence": s.raw_confidence,
                    "is_primary":   s.is_primary,
                    "derived_from": sorted(s.derived_from - {"__aggregator__"}),
                }
                for s in self.sources.values()
            ],
            "conflicts": self.conflicts(),
            # Pre-normalisation claim snapshot for ablation studies (tau sweep)
            "raw_claims": getattr(self, "_raw_claims_snapshot", None),
        }
