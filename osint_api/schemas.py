from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


TargetType = Literal["person", "domain", "ip", "org", "username", "email", "phone", "query", "cve"]


class UserAPIKeys(BaseModel):
    """
    Per-request API key overrides supplied by the user.
    Any key set here takes precedence over the server .env for that request only.
    Keys are never stored server-side — they live in the user's browser.
    """
    shodan: str | None = Field(default=None, description="Shodan API key")
    virustotal: str | None = Field(default=None, description="VirusTotal API key")
    censys_api_id: str | None = Field(default=None, description="Censys API ID")
    censys_api_secret: str | None = Field(default=None, description="Censys API Secret")
    newsapi: str | None = Field(default=None, description="NewsAPI key")
    ipinfo: str | None = Field(default=None, description="IPInfo token")
    github: str | None = Field(default=None, description="GitHub personal access token")
    twitter_bearer: str | None = Field(default=None, description="Twitter Bearer token")
    twitter_api_key: str | None = Field(default=None, description="Twitter API key")
    twitter_api_secret: str | None = Field(default=None, description="Twitter API secret")
    twitter_access_token: str | None = Field(default=None, description="Twitter access token")
    twitter_access_secret: str | None = Field(default=None, description="Twitter access secret")
    hybrid_analysis: str | None = Field(default=None, description="Hybrid Analysis API key")
    telegram_api_id: str | None = Field(default=None, description="Telegram API ID")
    telegram_api_hash: str | None = Field(default=None, description="Telegram API hash")
    intelx: str | None = Field(default=None, description="Intelligence X API key")
    abuseipdb: str | None = Field(default=None, description="AbuseIPDB API key")
    hibp: str | None = Field(default=None, description="Have I Been Pwned API key")
    securitytrails: str | None = Field(default=None, description="SecurityTrails API key")
ModeType = Literal["grounded", "rag", "narrative", "adaptive"]
IOCType = Literal[
    "cve_id", "ip_v4", "ip_v6", "domain", "url", "email",
    "md5", "sha1", "sha256", "mitre_id", "asn", "btc_address",
]


# ── Tool schemas ──────────────────────────────────────────────────────────────

class ToolInvocationRequest(BaseModel):
    tool: str = Field(..., examples=["shodan"])
    target: str = Field(..., min_length=1, examples=["8.8.8.8"])
    target_type: TargetType = Field(default="query")
    max_results: int = Field(default=5, ge=1, le=25)
    params: dict[str, Any] = Field(default_factory=dict)


class EvidenceHit(BaseModel):
    entity: str
    entity_type: str
    summary: str
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    source_url: str | None = None
    title: str | None = None
    timestamp: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class ToolResult(BaseModel):
    source: str
    query: str
    success: bool = True
    hits: list[EvidenceHit] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolInfo(BaseModel):
    name: str
    description: str
    supported_target_types: list[str]
    requires_api_key: bool = False
    enabled: bool = True


# ── Investigation schemas ─────────────────────────────────────────────────────

class InvestigationRequest(BaseModel):
    target: str = Field(..., min_length=1, examples=["8.8.8.8"])
    target_type: TargetType = Field(default="query")
    objective: str = Field(..., min_length=3, examples=["Identify open ports and CVEs"])
    tools: list[str] = Field(default_factory=list)
    locations: list[str] = Field(default_factory=list)
    mode: ModeType = Field(default="grounded")
    use_rag: bool = False
    max_results_per_tool: int = Field(default=5, ge=1, le=25)
    store_results_in_rag: bool = True
    additional_context: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    api_keys: UserAPIKeys | None = Field(default=None, description="Optional per-request API key overrides.")
    # Adaptive controller settings (used when mode="adaptive")
    adaptive_q_threshold: float = Field(default=0.75, ge=0.0, le=1.0, description="Stop adaptive loop when Q ≥ this value.")
    adaptive_max_rounds: int = Field(default=4, ge=1, le=10, description="Max adaptive rounds after the seed.")
    adaptive_max_tools_per_round: int = Field(default=3, ge=1, le=10, description="Tools to run per adaptive round.")
    # Phase 5: claim decomposition + verification
    run_verification: bool = Field(default=False, description="Decompose the report into atomic claims and verify each against the ESG.")


class InvestigationResponse(BaseModel):
    target: str
    target_type: TargetType
    objective: str
    mode: ModeType
    selected_tools: list[str]
    evidence: list[ToolResult]
    report: str
    rag_hits: list[dict[str, Any]] = Field(default_factory=list)
    entities: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Top entities extracted from all tool evidence.",
    )
    entity_count: int = 0
    claim_graph: dict[str, Any] | None = Field(
        default=None,
        description="Serialised EvidenceStateGraph claims for ablation studies.",
    )
    verification: dict[str, Any] | None = Field(
        default=None,
        description="Phase 5 claim verification result (decomposed claims linked to ESG).",
    )


# ── Query schemas (Phase 4 — simplified investigation interface) ──────────────

class QueryRequest(BaseModel):
    """
    Simplified query interface. Target type is auto-detected from the query
    string when not provided. Use `/investigations` for full control.
    """
    query: str = Field(
        ...,
        min_length=1,
        max_length=2000,
        description="Natural language OSINT query or a target identifier (IP, domain, CVE ID, username).",
        examples=["What are the known vulnerabilities for 8.8.8.8?"],
    )
    target_type: TargetType | None = Field(
        default=None,
        description="Leave null to auto-detect from the query string.",
    )
    mode: ModeType = Field(
        default="grounded",
        description=(
            "grounded=deterministic summary from live evidence; "
            "rag=grounded + RAG memory; "
            "narrative=model-generated analyst-style report."
        ),
    )
    use_rag: bool = Field(default=False, description="Augment with RAG knowledge base.")
    tools: list[str] = Field(
        default_factory=list,
        description="Override tool selection. Empty = auto-select by target type.",
    )
    max_results_per_tool: int = Field(default=5, ge=1, le=25)
    store_results_in_rag: bool = Field(default=True)
    api_keys: UserAPIKeys | None = Field(default=None, description="Optional per-request API key overrides.")


class QueryResponse(BaseModel):
    query: str
    target_type: TargetType
    mode: ModeType
    report: str
    confidence: str = Field(description="Low | Medium | High, derived from evidence count.")
    sources_used: list[str]
    evidence_count: int
    rag_hits_count: int
    duration_ms: float


# ── Extract schemas ───────────────────────────────────────────────────────────

class ExtractRequest(BaseModel):
    """
    Extract Indicators of Compromise (IOCs) and entities from raw text.
    Regex-based; no model inference required — fast and deterministic.
    """
    text: str = Field(
        ...,
        min_length=1,
        max_length=50_000,
        description="Raw text to extract IOCs from.",
        examples=["We observed CVE-2023-44487 exploited from 185.220.101.1 targeting example.com"],
    )
    types: list[IOCType] | None = Field(
        default=None,
        description="IOC types to extract. Null = extract all types.",
    )
    include_context: bool = Field(
        default=True,
        description="Include surrounding text snippet for each IOC.",
    )
    context_window: int = Field(
        default=80,
        ge=0,
        le=500,
        description="Characters of context on each side of the IOC.",
    )
    deduplicate: bool = Field(
        default=True,
        description="Remove duplicate IOC values within the same type.",
    )


class IOCHit(BaseModel):
    type: IOCType
    value: str
    confidence: float = Field(ge=0.0, le=1.0)
    start: int = Field(description="Character offset in the original text.")
    end: int
    context: str | None = Field(default=None)


class ExtractResponse(BaseModel):
    iocs: list[IOCHit]
    summary: dict[str, int] = Field(
        description="Count of IOCs per type.",
        examples=[{"cve_id": 1, "ip_v4": 2}],
    )
    total: int
    text_length: int


# ── RAG schemas ───────────────────────────────────────────────────────────────

class RAGIngestRequest(BaseModel):
    doc_id: str | None = None
    content: str = Field(..., min_length=1)
    source: str = Field(default="manual")
    title: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RAGQueryRequest(BaseModel):
    query: str = Field(..., min_length=1)
    top_k: int = Field(default=5, ge=1, le=20)
    objective: str | None = None
    domain: str | None = Field(
        default=None,
        description="Filter by domain: cybersecurity | financial_fraud | person_osint | geopolitical",
    )
    min_confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class RAGQueryResponse(BaseModel):
    query: str
    hits: list[dict[str, Any]]
    answer: str


# ── Entity extraction schemas ─────────────────────────────────────────────────

class EntityRequest(BaseModel):
    """Extract named entities and build a knowledge graph from raw text."""
    text: str = Field(
        ...,
        min_length=1,
        max_length=200_000,
        description="Raw text to extract entities from.",
        examples=["APT28 exploited CVE-2023-44487 from 185.220.101.1 targeting nato.int"],
    )
    source: str = Field(
        default="manual",
        description="Label for traceability (tool name, filename, etc.).",
    )
    use_spacy: bool = Field(
        default=True,
        description="Run spaCy NER in addition to regex patterns. Requires spaCy installed.",
    )
    relationship_window: int = Field(
        default=150,
        ge=50,
        le=500,
        description="Character window for co-occurrence relationship detection.",
    )
    format: Literal["default", "json-ld", "cytoscape"] = Field(
        default="default",
        description=(
            "default=flat entity+relationship lists; "
            "json-ld=W3C linked data graph; "
            "cytoscape=Cytoscape.js elements for graph rendering."
        ),
    )


class EntityInfo(BaseModel):
    id: str
    label: str
    value: str
    count: int
    sources: list[str]
    metadata: dict[str, Any] = Field(default_factory=dict)


class RelationshipInfo(BaseModel):
    id: str
    source: str
    target: str
    relation: str
    weight: float
    evidence: list[str] = Field(default_factory=list)


class EntityResponse(BaseModel):
    entity_count: int
    relationship_count: int
    entities: list[EntityInfo]
    relationships: list[RelationshipInfo]
    graph: dict[str, Any] | None = Field(
        default=None,
        description="Populated when format=json-ld or format=cytoscape.",
    )


# ── Health schema ─────────────────────────────────────────────────────────────

class ComponentStatus(BaseModel):
    status: Literal["ok", "degraded", "unavailable"]
    detail: str | None = None


class HealthResponse(BaseModel):
    status: Literal["healthy", "degraded", "unhealthy"]
    version: str
    components: dict[str, ComponentStatus]
