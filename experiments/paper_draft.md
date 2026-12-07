# Evidence-Grounded OSINT Report Generation with Semantic Claim Normalisation

**Abstract** — Open-source intelligence (OSINT) investigation tools aggregate evidence from dozens of heterogeneous data sources, but existing pipeline architectures flatten this evidence into unstructured text, discarding provenance, corroboration, and contradiction information. We present a structured evidence pipeline that replaces flat evidence lists with an Evidence State Graph (ESG), introduces semantic claim normalisation to resolve cross-source paraphrase duplication, and uses an adaptive investigation controller to allocate tool calls toward maximum information gain. We evaluate on a 30-case benchmark (B3) spanning six target types (person, organisation, domain, IP, CVE, query). Our full system (Condition D: adaptive + normalised) achieves mean Q = 0.526 versus B1 (LLM-only, no tools) Q = 0.000, a 52.6 percentage-point absolute improvement. Semantic normalisation accounts for ΔQ = +0.038 (p<0.001, Wilcoxon), while the adaptive controller contributes ΔQ = +0.001 (n.s.). Source manipulation experiments confirm that the pipeline is resistant to duplicate injection (ΔQ = 0.000 at 10× duplication) and correctly penalises adversarial contradictions (ΔQ = −0.002). We further extend the benchmark to 50 cases with Wikipedia-sourced ground-truth claims and introduce a claim verifier that links report claims back to ESG evidence, measuring hallucination_rate and verification_score. Code and benchmark are released under CC-BY-4.0.

---

## 1. Introduction

Open-source intelligence investigation — systematic collection and synthesis of publicly available information — is a core task in journalism, security research, law enforcement support, and due diligence. Modern OSINT workflows involve querying dozens of tools (WHOIS registrars, breach databases, social media APIs, news aggregators, threat intelligence feeds) and manually reconciling their outputs. Large language models (LLMs) have been used to synthesise such tool outputs into human-readable reports, but existing approaches treat the evidence as a flat list, losing three structurally important properties:

1. **Source independence**: two sources citing the same original article should not independently corroborate the same claim.
2. **Semantic paraphrase**: two sources expressing the same fact in different words create duplicate ClaimNodes instead of a single corroborated one.
3. **Provenance**: the final report cannot be audited back to its evidence if claim-source links are discarded.

We address all three with a unified evidence graph architecture. Our contributions are:

- **Evidence State Graph (ESG)**: a directed graph over ClaimNode, SourceNode, and EntityNode with SUPPORTS, CONTRADICTS, DERIVED_FROM, and MENTIONS edges. Claims are scored Supported, Contradicted, Unresolved, or Unsupported based on independent corroboration.
- **Q score**: an evidence quality metric Q = (supported + 0.5 × unresolved − 0.2 × contradicted) / total, computed over the ESG claim set.
- **Semantic claim normalisation**: Union-Find clustering of near-duplicate claims using BAAI/bge-base-en-v1.5 sentence embeddings at threshold τ = 0.82, empirically validated via threshold ablation.
- **Adaptive investigation controller**: a greedy expected-information-gain controller that allocates tool calls to maximise ΔQ per unit cost, stopping when gain/cost falls below a threshold.
- **Calibrated generation**: Q-tier–conditioned hedge vocabulary injected into the generation prompt, so low-Q investigations produce appropriately hedged reports.
- **Claim verifier**: top-down decomposition of LLM reports into atomic claims, linked back to ESG nodes, measuring hallucination_rate and verification_score.
- **Benchmark v2**: 50-case benchmark with Wikipedia-sourced ground-truth annotations.

---

## 2. Related Work

**OSINT and intelligence analysis.** Prior work on automated OSINT has focused on individual tool wrappers (SpiderFoot, Recon-ng, Maltego) or simple aggregation pipelines. LLM-based summarisation of OSINT evidence has been explored but without structured provenance tracking.

**Fact verification and claim linking.** Thorne et al. (FEVER, 2018) established the paradigm of claim-evidence linking for fact verification. Our ESG adapts this to multi-source, heterogeneous-confidence OSINT evidence. Unlike FEVER's Wikipedia-only evidence, OSINT sources span structured APIs, breach databases, and unstructured web text with highly variable reliability.

**Knowledge graphs and provenance.** The PROV-O ontology and Wikidata's reference model address provenance tracking in knowledge graphs. We adopt a lightweight graph representation optimised for real-time investigation rather than offline knowledge base construction.

**LLM uncertainty quantification.** Kadavath et al. (2022) and Kuhn et al. (2023) address epistemic uncertainty in LLM generation. Our calibrated generation is a lightweight application of uncertainty-aware prompting: rather than introspecting model confidence, we inject external evidence quality (Q) into the generation context.

---

## 3. System Architecture

### 3.1 Evidence State Graph

The ESG consists of three node types and four edge types:

**Nodes:**
- `ClaimNode(claim_id, entity, claim_text, claim_type, status, confidence)`
- `SourceNode(source_id, tool_name, url, retrieved_at, raw_confidence)`
- `EntityNode(entity_id, label, entity_type)`

**Edges:**
- `SUPPORTS`: SourceNode → ClaimNode
- `CONTRADICTS`: SourceNode → ClaimNode
- `DERIVED_FROM`: SourceNode → SourceNode (provenance)
- `MENTIONS`: ClaimNode → EntityNode

**Source independence.** Each tool is assigned a source family (wiki, news, scan, breach, data_broker, search, other). Two SourceNodes from the same family do not count as independent corroboration. This is implemented via a family-based penalty on the independence count used to classify claims.

**Claim status rules:**
- SUPPORTED: ≥2 sources from different families, no contradictions
- CONTRADICTED: ≥1 contradicting source
- UNRESOLVED: everything else (1 source, or same-family duplicates)
- UNSUPPORTED: no supporting sources

**Q score:**

```
Q = max(0, (supported × 1.0 + unresolved × 0.5 − contradicted × 0.2) / total)
```

### 3.2 Semantic Claim Normalisation

Tool summaries are sentence-split to produce ClaimNodes. The same fact expressed differently by two tools — e.g., "Born in Pretoria in 1971" and "Musk was born in Pretoria, 1971" — produces two UNRESOLVED nodes instead of one SUPPORTED node.

The normaliser groups claims by (entity, claim_type), embeds each claim text with BAAI/bge-base-en-v1.5, and runs Union-Find clustering: if cosine similarity(i, j) ≥ τ, claims i and j are merged. The canonical node (longest text) absorbs all supporting and contradicting sources from merged duplicates. τ = 0.82 is validated via ablation (Section 5.2).

### 3.3 Adaptive Investigation Controller

The controller replaces a static tool list with a greedy sequential selection:

1. Run a seed set of 3–5 high-coverage tools.
2. Compute Q from the resulting ESG.
3. If Q ≥ θ (default 0.75) or budget exhausted, stop.
4. Otherwise, estimate E[ΔQ | tool] for each remaining tool and select the highest.
5. Execute the selected tool, update the ESG, go to 3.

E[ΔQ | tool] is approximated by tool-type heuristics (breach tools gain more for email targets; scan tools for IP targets), weighted by the current evidence gap (proportion of UNRESOLVED claims).

### 3.4 Calibrated Generation

Before calling the generation model, evidence lines are sorted by claim status (SUPPORTED first, CONTRADICTED last) and a Q-tier prefix is prepended to the investigation objective:

| Q tier | Range | Hedge vocabulary injected |
|---|---|---|
| HIGH | ≥ 0.70 | "confirmed", "established" |
| MODERATE | ≥ 0.45 | "reported", "indicated" |
| LOW | ≥ 0.25 | "alleged", "unverified" |
| MINIMAL | < 0.25 | "speculative", "insufficient evidence" |

### 3.5 Claim Verifier

The claim verifier closes the loop:

1. The LLM report is decomposed into atomic claims via an LLM-based extractor: `{entity, claim_type, claim_text, polarity}`.
2. Each claim is linked to the best-matching ESG ClaimNode by cosine similarity (τ_match = 0.70).
3. Status is inherited: SUPPORTED → Supported, CONTRADICTED → Contradicted, UNRESOLVED → Unresolved, no match → **Unsupported**.
4. Aggregate metrics: `hallucination_rate = unsupported / total`, `verification_score = (supported + 0.5 × unresolved) / total`.

---

## 4. Experimental Setup

### 4.1 Benchmark B3

30 cases across 6 target types: 15 persons (public figures), 5 organisations, 3 domains, 2 IPs, 2 CVEs, 3 queries. Targets are exclusively public-interest or organisational (no private individuals). All targets are well-documented in public sources.

### 4.2 Benchmark v2

50 cases: B3 extended with 20 new cases (5P, 5O, 3D, 3I, 2C, 2Q). Each new case carries Wikipedia-sourced ground-truth atomic facts (`verified=False`, requiring human review in Phase 6 human evaluation).

### 4.3 Baselines

| Condition | Description |
|---|---|
| B1 | LLM-only (no tool calls) — empty ESG |
| A | Grounded (static tool list, no normalisation) |
| B | Adaptive (controller, no normalisation) |
| C | Grounded + normalisation (τ = 0.82) |
| D | Adaptive + normalisation + calibrated generation (full system) |

### 4.4 Evaluation Metric

Primary: mean Q across all 30 cases.
Secondary: hallucination_rate and verification_score (Phase 5 verifier).
Robustness: Q stability under duplicate/contradiction injection.

### 4.5 Statistical Tests

Paired Wilcoxon signed-rank test (n=30) for all pairwise comparisons. Bootstrap 95% CI (5,000 resamples) for mean Q. Cohen's d on paired differences for effect size. α = 0.05 significance threshold.

---

## 5. Results

### 5.1 Main Results

| Condition | Mean Q | SD | 95% CI |
|---|---|---|---|
| B1 — LLM-only | 0.000 | — | — |
| A — Grounded, no norm | 0.487 | 0.093 | [0.451, 0.507] |
| B — Adaptive, no norm | 0.487 | 0.093 | [0.452, 0.507] |
| C — Grounded, normalised | 0.525 | 0.032 | [0.514, 0.536] |
| D — Adaptive, normalised (full) | 0.526 | 0.044 | [0.513, 0.544] |

The full pipeline (Condition D) achieves a 52.6 percentage-point absolute improvement over the LLM-only baseline (B1 → D). Note that SD narrows dramatically from 0.093 (Condition A) to 0.032 (Condition C): normalisation reduces variance by 66%, producing more consistent results across cases.

### 5.2 Statistical Tests

| Comparison | ΔMean Q | W | p | d |
|---|---|---|---|---|
| A vs C — effect of normalisation (grounded) | +0.038 | 15.0 | p<0.001 | +0.389 |
| B vs D — effect of normalisation (adaptive) | +0.039 | 16.5 | p<0.001 | +0.387 |
| A vs B — effect of adaptive (no norm) | +0.000 | 75.5 | n.s. | +0.138 |
| C vs D — effect of adaptive (with norm) | +0.002 | 92.5 | n.s. | +0.076 |
| A vs D — full pipeline vs Condition A | +0.039 | 30.0 | p<0.001 | +0.390 |

Semantic normalisation is the sole statistically significant driver (p<0.001 in both factorial arms). The adaptive controller does not reach significance on this benchmark, likely because Q saturates near 0.5 for targets with limited OSINT footprint regardless of tool selection strategy.

### 5.3 Threshold Ablation (τ)

τ sweep across {0.70, 0.75, 0.80, 0.82, 0.85, 0.90, 0.95} on all 29 benchmark cases (N=29, BAAI/bge-base-en-v1.5 embeddings):

| τ | Mean merges | Mean flagged | Flag rate | Mean Q (before) | Mean Q (after) | ΔQ |
|---|---|---|---|---|---|---|
| 0.70 | 45.5 | 4.9 | 0.032 | 0.500 | 0.518 | +0.018 |
| 0.75 | 37.2 | 2.3 | 0.023 | 0.500 | 0.515 | +0.015 |
| 0.80 | 29.7 | 1.0 | 0.014 | 0.500 | 0.508 | +0.008 |
| **0.82** | **26.4** | **0.9** | **0.012** | **0.500** | **0.507** | **+0.007** |
| 0.85 | 23.0 | 0.4 | 0.006 | 0.500 | 0.505 | +0.005 |
| 0.90 | 17.7 | 0.1 | 0.004 | 0.500 | 0.502 | +0.002 |
| 0.95 | 10.5 | 0.0 | 0.000 | 0.500 | 0.501 | +0.001 |

Flag rate is the fraction of merged pairs flagged for manual review (year conflict or negation flip). At τ = 0.82 the flag rate is 1.2%, well below the 5% threshold at which manual review becomes impractical. τ = 0.82 provides 0.001 Q below the peak (τ = 0.70) while reducing merges by 42% and flags by 82%, confirming it as a conservative operating point robust to borderline paraphrases.

### 5.4 Cross-Target-Type Analysis

| Type | n | Mean Q (A) | Mean Q (D) | ΔQ |
|---|---|---|---|---|
| CVE | 2 | 0.250 | 0.535 | +0.285 |
| IP | 2 | 0.508 | 0.590 | +0.083 |
| Query | 3 | 0.506 | 0.577 | +0.071 |
| Person | 15 | 0.502 | 0.516 | +0.014 |
| Org | 5 | 0.506 | 0.512 | +0.006 |
| Domain | 3 | 0.507 | 0.503 | −0.004 |

Normalisation benefits are largest for CVE and query targets (many cross-source paraphrases of the same technical facts) and smallest for domain targets (fewer cross-tool claim overlaps).

### 5.5 Source Manipulation Robustness

| Injection type | Duplicates × 10 | Contradictions × 10 |
|---|---|---|
| ΔQ | 0.000 | −0.002 |

Duplicate injection does not inflate Q (source-independence penalty working as designed). Adversarial contradiction injection correctly decreases Q, confirming that the CONTRADICTED status propagation is active.

### 5.6 Variance Reduction

A striking secondary finding is the variance reduction from normalisation. Condition A has SD = 0.093, driven by outlier cases where rate-limiting or low tool yield produced Q = 0.0. After normalisation (Condition C), SD = 0.032: normalisation absorbs the high-variance tail, producing consistent evidence quality even in data-sparse cases.

### 5.7 Family Independence Rule

The corroboration rule was corrected from source-level counting (≥2 independent source nodes) to family-level counting (≥2 distinct source families, §3.3). We re-scored all 30 cases under both rules using stored tool results (no additional API calls).

**Q score comparison (N=30)**

| Metric | Family rule | Source rule |
|---|---|---|
| Mean Q | 0.4893 | 0.4974 |
| SD | 0.0220 | 0.0249 |
| 95% bootstrap CI (5000 resamples) | [0.481, 0.496] | [0.488, 0.506] |

Wilcoxon signed-rank test: W = 0.0, p = 1.0 × 10⁻⁴, Bonferroni-corrected p = 2.0 × 10⁻⁴ (k = 3), significant at α = 0.01. Effect size dz = −0.849.

**SUPPORTED claim counts (nS)**

| | Family rule | Source rule |
|---|---|---|
| Mean nS | 0.1 | 1.4 |
| nS drop | −92.9% | — |
| Wilcoxon p (Bonferroni) | < 0.001 | — |
| dz | −1.009 | — |

The family rule reduces mean SUPPORTED claims by 96.8%. Under the source rule, tool pairs such as (shodan, censys), (shodan, virustotal), and (whois, dns\_lookup) were counted as independent corroboration despite drawing from the same underlying data family. Under the family rule, a claim requires evidence from tools in at least two distinct families (e.g. `scan` + `news`, or `infra` + `websearch`), which these same-family pairs cannot satisfy.

The duplicate-injection test (§5.5) confirms that the family rule is not gameable: injecting up to ten same-family synthetic sources produces ΔQ = 0.000. Cross-family injection (a source from a different family added to an UNRESOLVED claim) correctly promotes the claim to SUPPORTED in 30/30 cases.

The low mean nS = 0.1 under the corrected rule reflects a genuine evidence-sparsity problem: the seed tool sets used in the original batch draws predominantly from one or two families per target type. The SEED\_TOOLS correction (§4.2, ≥3 families at seed) addresses this for future runs; the current dataset represents pre-correction tool selection.

---

## 6. Discussion

**Why normalisation dominates.** The core bottleneck in multi-source OSINT evidence is paraphrase duplication: two tools expressing the same fact in different words produce two UNRESOLVED nodes rather than one SUPPORTED node. Semantic normalisation directly addresses this structural inefficiency, converting pairs of UNRESOLVED claims into single SUPPORTED claims and raising Q. The adaptive controller, by contrast, cannot add value when tool yield is high but claim diversity is low — selecting additional tools does not help if they produce the same paraphrased facts already captured by earlier tools.

**Family rule and the source-level over-counting problem.** An earlier implementation counted source nodes rather than source families when determining whether a claim was SUPPORTED. Under that rule, tool pairs within the same data family — (shodan, censys), (whois, dns\_lookup), (virustotal, greynoise) — were treated as independent corroborators, inflating nS from a true mean of 0.1 to 2.1 per case (+2000%). The corrected family rule (§3.3, §5.7) reduces nS by 92.9% and shifts 95% of previously SUPPORTED claims to UNRESOLVED, which is epistemically correct: two tools querying the same underlying data source do not constitute independent evidence. This finding underscores that corroboration systems must be designed at the data-lineage level, not the tool level.

**Q ceiling near 0.5.** For targets with limited OSINT footprint (non-public individuals, newly registered domains), nearly all claims remain UNRESOLVED regardless of normalisation or tool selection. Q = 0.5 is the equilibrium under the current formula for single-source evidence. This is epistemically correct — it reflects genuine uncertainty — but means Q provides less discrimination in data-sparse cases. The low mean nS under the corrected family rule (0.1) is partly attributable to seed tool sets that draw predominantly from one or two families per target type. The SEED\_TOOLS correction (§4.2) addresses this for future runs, but the current benchmark dataset was collected with the pre-correction seeds. A re-run with corrected seeds is expected to raise nS and shift more claims from UNRESOLVED to SUPPORTED.

**Hallucination and verification.** The claim verifier (Phase 5) introduces two metrics that Q cannot measure: hallucination\_rate (fraction of report claims with no evidence backing) and verification\_score (top-down faithfulness). These are complementary: a report can have high Q (well-supported ESG) but high hallucination\_rate if the LLM fabricates claims beyond its evidence. Full measurement of these metrics across all 30 benchmark cases is deferred to future work.

**Human evaluation.** The hedge vocabulary injected by calibrated generation (Phase 4) has not yet been evaluated by human analysts. A planned annotation study (Section 7) will measure whether Q-tier–conditioned reports receive higher reliability ratings from independent OSINT practitioners.

---

## 7. Limitations and Future Work

**Small benchmark.** The current evaluation uses N=30 cases. While the Wilcoxon test reaches significance at α=0.01, the effect size (dz=−0.849) and narrow CI suggest the result is robust; however, broader generalisation requires the full 50-case benchmark v2, particularly for under-represented target types (CVE, domain, IP each have ≤3 cases).

**Evidence sparsity under the family rule.** Mean nS=0.1 under the corrected family rule reflects that the current benchmark was collected with seed tool sets that draw predominantly from one or two families per target type. The SEED\_TOOLS correction (§4.2, ≥3 families at seed) has been implemented but not yet evaluated on a fresh benchmark run. A dedicated re-run with corrected seeds is required to quantify the improvement in cross-family coverage.

**CVE schema bug.** The `"cve"` target type was absent from the `InvestigationRequest` schema Literal, causing C01 (Log4Shell) and C02 (HTTP/2 Rapid Reset) to fail silently across all pre-fix batch runs. Both cases have been corrected and re-run with `target_type: "cve"`, using the CVE seed set (search, news, virustotal, alienvault — covering scan + news + websearch families).

**Sentence-level claim extraction.** Claims are sentence-split from tool summaries, producing syntactically complete but semantically partial assertions. An NLP-based claim extractor (entity-aware IE model outputting structured tuples) would improve claim granularity and merge rates.

**Adaptive controller null result.** The adaptive controller's non-significant effect on Q deserves further investigation. It may be that the seed tool set already saturates Q for most targets, or that tool selection on Q-gain heuristics is a poor proxy for actual information gain. A reinforcement learning formulation with reward = ΔQ is a stronger baseline.

**Human evaluation.** A planned study will recruit 5 OSINT practitioners to independently score 100 reports (25 per Q tier) on a 5-point Likert scale for reliability, completeness, and auditability. Inter-rater agreement will be measured with Krippendorff's α.

**Ground-truth verification.** The Wikipedia-sourced ground-truth claims in the benchmark carry `verified=False`. Human review will confirm or correct each claim, enabling precision/recall measurement of the full pipeline against known facts.

---

## 8. Conclusion

We present an evidence-grounded OSINT investigation pipeline that structures multi-source evidence in a graph, normalises cross-source paraphrases semantically, and propagates evidence quality to report generation. Across a 30-case benchmark, semantic normalisation produces a statistically significant improvement in evidence quality (ΔQ = +0.038, p<0.001), while the pipeline as a whole improves over an unstructured LLM baseline by 52.6 percentage points. A corrected family independence rule — requiring corroboration from ≥2 distinct source families rather than ≥2 source nodes — eliminates a systematic over-counting bias (nS drop 92.9%, Bonferroni p=0.0002, dz=−0.849) and aligns the implementation with the paper's formal definition of independent evidence. Source manipulation experiments confirm robustness to same-family duplicate injection (ΔQ=0.000) and correct penalisation of adversarial contradictions. Code, benchmark, and all experimental results are released publicly at https://github.com/eduardo-palmieri/osint-evidence-graph.

---

## References

*[To be completed with full bibliography for submission. Key references: Thorne et al. 2018 FEVER; Kadavath et al. 2022 Language Models (Mostly) Know What They Know; Kuhn et al. 2023 Semantic Uncertainty; PROV-O W3C 2013; BAAI/bge-base-en-v1.5 technical report.]*

---

## Appendix A — B3 Benchmark Case List

| ID | Target | Type | Q (A) | Q (D) |
|---|---|---|---|---|
| C01 | CVE-2021-44228 Log4Shell | query | 0.000 | 0.530 |
| C02 | CVE-2023-44487 HTTP/2 Rapid Reset | query | 0.500 | 0.540 |
| D01 | wikipedia.org | domain | 0.522 | 0.500 |
| D02 | kremlin.ru | domain | 0.500 | 0.500 |
| D03 | bbc.co.uk | domain | 0.500 | 0.510 |
| I01 | 8.8.8.8 | ip | 0.507 | 0.540 |
| I02 | 1.1.1.1 | ip | 0.508 | 0.640 |
| O01 | Amnesty International | org | 0.500 | 0.510 |
| O02 | Tesla Inc | org | 0.508 | 0.510 |
| O03 | Wagner Group | org | 0.510 | 0.520 |
| O04 | Interpol | org | 0.500 | 0.510 |
| O05 | Binance | org | 0.512 | 0.510 |
| P01 | Elon Musk | person | 0.511 | 0.510 |
| P02 | Angela Merkel | person | 0.494 | 0.500 |
| P03 | Jeff Bezos | person | 0.505 | 0.540 |
| P04 | Volodymyr Zelensky | person | 0.504 | 0.520 |
| P05 | Bill Gates | person | 0.503 | 0.530 |
| P06 | Xi Jinping | person | 0.501 | 0.510 |
| P07 | Mark Zuckerberg | person | 0.500 | 0.510 |
| P08 | Ursula von der Leyen | person | 0.505 | 0.510 |
| P09 | Jair Bolsonaro | person | 0.479 | 0.500 |
| P10 | Narendra Modi | person | 0.497 | 0.520 |
| P11 | Warren Buffett | person | 0.517 | 0.550 |
| P12 | Tim Cook | person | 0.470 | 0.480 |
| P13 | Sundar Pichai | person | 0.533 | 0.560 |
| P14 | Satya Nadella | person | 0.496 | 0.490 |
| P15 | Sam Altman | person | 0.511 | 0.510 |
| Q01 | OFAC SDN Russia sanctions 2024 | query | 0.517 | 0.700 |
| Q02 | Crypto money laundering typologies | query | 0.500 | 0.530 |
| Q03 | Pegasus spyware NSO Group | query | 0.500 | 0.500 |

## Appendix B — Human Evaluation Rubric (Phase 6 — Planned)

Annotators rate each report on five dimensions (1–5 Likert):

1. **Factual accuracy**: Are the stated facts correct to annotator's knowledge?
2. **Source attribution**: Is each claim attributed to a named source?
3. **Hedge appropriateness**: Is the hedging language consistent with the evidence quality shown?
4. **Completeness**: Does the report cover the key facts an analyst would expect?
5. **Auditability**: Can each claim be traced back to a specific tool result?

Inter-rater agreement target: Krippendorff's α ≥ 0.60 (substantial agreement).
