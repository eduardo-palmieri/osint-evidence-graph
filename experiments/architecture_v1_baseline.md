# OSINT LLM System — Architecture v1.0 Baseline

**Tagged:** `v1.0-baseline`  
**Date:** 2026-11-13  
**Purpose:** Reference document for PhD evaluation. All future contributions are measured against this baseline.

---

## 1. System Overview

The system is an **OSINT investigation framework** that:

1. Accepts a natural-language investigation request (target + objective)
2. Selects and executes 10–45 OSINT tools in parallel
3. Aggregates results into a structured evidence graph
4. Generates a report using a fine-tuned language model

It is **not** a novel architecture in the sense of a new neural network design.  
It is an **Enhanced LLM Framework with Tool Augmentation** — a ReAct-style pipeline with custom extensions for OSINT.

---

## 2. Component Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                        API Layer (FastAPI)                       │
│   POST /investigations  POST /query  GET /tools  POST /extract  │
└───────────────────────────┬─────────────────────────────────────┘
                            │ InvestigationRequest
                            ▼
┌─────────────────────────────────────────────────────────────────┐
│                     OSINTOrchestrator                           │
│                                                                  │
│  select_tools(target_type) ──► [tool_name_1 … tool_name_N]     │
│                                                                  │
│  collect() ─── asyncio.gather ──► [ToolResult × N]             │
│                 (120s timeout per tool)                          │
│                                                                  │
│  EvidenceStateGraph.from_tool_results()                         │
│    ├── ClaimNodes (atomic facts, extracted by sentence)         │
│    ├── SourceNodes (tool + URL + independence flag)             │
│    ├── EntityNodes (NER entities)                               │
│    ├── SUPPORTS / CONTRADICTS / DERIVED_FROM edges              │
│    ├── Conflict detection (same entity, different values)       │
│    └── Confidence computation (independent corroboration)       │
│                                                                  │
│  RAG query (Qdrant hybrid) ──► rag_hits                         │
│                                                                  │
│  ModelService.generate_grounded_summary()                        │
│    └── Fine-tuned LLaMA-3.2 (osint_model/)                     │
│                                                                  │
│  append evidence_graph.to_report_block()                        │
└───────────────────────────┬─────────────────────────────────────┘
                            │ InvestigationResponse
                            ▼
                    ┌───────────────┐
                    │  JSON / CLI   │
                    └───────────────┘
```

---

## 3. Data Flow

```
InvestigationRequest
    │
    ├─ target: str           (e.g. "Elon Musk")
    ├─ target_type: str      (person | domain | ip | org | cve | email | phone | query)
    ├─ objective: str
    └─ mode: str             (grounded | rag | narrative)
    │
    ▼
select_tools()  →  static lookup table per target_type (40+ tools for person)
    │
    ▼
asyncio.gather([tool.run(target) for tool in selected_tools])
    │
    ▼
list[ToolResult]
    ├─ ToolResult.source: str
    ├─ ToolResult.hits: list[EvidenceHit]
    └─ EvidenceHit: {entity, entity_type, summary, confidence, source_url, ...}
    │
    ▼
EvidenceStateGraph  (NEW — v1.0)
    ├─ Claim extraction (sentence splitting + field detection)
    ├─ Source independence modelling
    ├─ Contradiction detection
    ├─ Computed confidence replacing hardcoded values
    └─ Sufficiency score Q ∈ [0,1]
    │
    ▼
to_evidence_lines()  →  list[str] for LLM prompt
    │
    ▼
ModelService.generate_grounded_summary(evidence_lines, rag_lines)
    └─ Prompt format: "Target: X Target Type: Y Objective: Z LIVE_EVIDENCE:\n- ..."
    │
    ▼
report: str + "\n\n---\n" + evidence_graph.to_report_block()
```

---

## 4. Tool Registry (v1.0 Baseline)

### By category

| Category | Tools | Notes |
|---|---|---|
| Threat intel | shodan, censys, virustotal, abuseipdb, greynoise, threatfox, urlhaus, hybrid_analysis, alienvault | Most require API keys |
| Passive DNS / WHOIS | whois, dns_lookup, dns_reverse, dns_email_security, crt_sh, hackertarget_hostsearch | Free / limited |
| People data | wikidata, wikipedia, peopledatalabs, fullcontact, apollo, skiptracing | Mixed free/paid |
| Social media | twitter, telegram, github, facebook, instagram_scraper, tiktok, youtube, linkedin | Most rate-limited |
| Username OSINT | sherlock, maigret, whatsmyname, social_analyzer | Open source |
| Breach / dark web | hibp, intelx, breachdirectory, leaklookup, hudsonrock | Key required |
| Sanctions | ofac_sanctions, opensanctions | Free |
| Corporate | opencorporates | Public benefit pending |
| News | gdelt, news, gnews, eventregistry, worldnews, thenewsapi, currents | Mixed |
| Frameworks | spiderfoot, reconng, amass, theharvester, photon, maltego | Local install |
| Web search | search, ahmia | Custom |
| Email tools | holehe, mailcat, zehef, emailrep, hunter, email_permutation | Mixed |

---

## 5. RAG Pipeline (v1.0 Baseline)

```
RAGServiceV2 (rag/pipeline.py)
├─ Vector store: Qdrant (qdrant_storage/)
├─ BM25 index: pickled (qdrant_storage/bm25_index.pkl)
├─ Embedder: sentence-transformers (rag/embedder.py)
├─ Reranker: cross-encoder (rag/reranker.py)
└─ Hybrid retrieval: RRF fusion of dense + sparse scores

Ingest paths:
  1. python -m rag.pipeline --ingest --jsonl data_processed/all.jsonl
  2. python -m rag.folder_ingest [--folder RAG_Ingest]
  3. orchestrator.ingest_tool_results() (auto on each investigation)
```

---

## 6. Known Limitations (PhD Critical Gaps)

| # | Limitation | Severity | Planned Fix |
|---|---|---|---|
| L1 | Tool selection is a **static lookup table** — no dynamic reasoning | Critical | Phase 2: Adaptive controller |
| L2 | Hardcoded confidence scores in tools (0.82, 0.65 …) | Critical | Fixed in v1.0 by EvidenceStateGraph |
| L3 | Source independence not modelled before v1.0 | Critical | Fixed in v1.0 by EvidenceStateGraph |
| L4 | Single-agent pipeline — not multi-agent | High | Phase 3: Planner/Executor split |
| L5 | No uncertainty propagation to report generation | High | Phase 4: Calibrated generation |
| L6 | Claim extraction is sentence-split heuristic | Medium | Phase 2: NLP-based claim extraction |
| L7 | No temporal reasoning (old evidence treated same as new) | Medium | Phase 3: timestamp-weighted confidence |
| L8 | RAG poisoning: no validation on folder_ingest | Medium | Security review backlog |
| L9 | No scientific evaluation against baseline | — | Phase 1 (this document) |

---

## 7. Baseline Metrics (to be filled after batch run)

| Metric | Value | Date |
|---|---|---|
| Precision (correct_claims / sampled) | — | — |
| Recall (GT facts present / total GT) | — | — |
| Hallucination rate | — | — |
| Supported claim rate | — | — |
| Mean evidence quality Q | — | — |
| Mean investigation duration (s) | — | — |
| Tools succeeded / attempted (%) | — | — |

*Fill these after scoring `experiments/scoring/scores_v1_baseline.csv`.*

---

## 8. File Map (key files only)

```
OSINT_LLM_Project/
├── osint_api/
│   ├── schemas.py                 # EvidenceHit, ToolResult, InvestigationResponse
│   ├── services/
│   │   ├── orchestrator.py        # Main investigation pipeline
│   │   ├── evidence_graph.py      # EvidenceStateGraph (NEW v1.0)
│   │   ├── model_service.py       # LLM inference wrapper
│   │   ├── tool_registry.py       # Tool registration
│   │   └── entity_extractor.py   # NER post-processing
│   └── tools/                     # ~45 tool implementations
│
├── rag/
│   ├── pipeline.py                # RAGServiceV2
│   ├── folder_ingest.py           # Multi-format folder ingestor
│   ├── chunker.py
│   ├── embedder.py
│   ├── reranker.py
│   └── retriever.py               # HybridRetriever (RRF)
│
├── osint_model/                   # Fine-tuned LLaMA-3.2 weights
├── experiments/
│   ├── batch_investigate.py       # Phase 1 batch runner
│   ├── outputs/                   # Investigation JSON outputs (.gitignored)
│   └── scoring/
│       ├── score_template.csv     # Manual scoring sheet
│       └── scoring_guide.md       # Scoring instructions
│
└── RAG_Ingest/                    # Drop files here to ingest (.gitignored)
```
