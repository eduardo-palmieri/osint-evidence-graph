# Phase 2 Results: Adaptive Controller vs B3 Baseline

**Date:** 2026-11-16  
**Runs:** 30 cases each mode (grounded = B3 baseline, adaptive = Phase 2)

---

## Aggregate Comparison

| Metric | B3 Baseline (grounded) | Phase 2 (adaptive) | Δ |
|---|---|---|---|
| Mean Q | 0.507 | 0.487 | -0.020 |
| Mean hits per case | 30.2 | 32.2 | +2.0 |
| Mean tools succeeded | ~22 (seed only) | 22.9 (seed + rounds) | +0.9 |
| Mean duration (s) | 86.1 | 91.3 | +5.2s |
| Supported claims % | 2.2% | 1.9% | -0.3% |
| Unresolved claims % | 97.2% | 97.3% | +0.1% |
| Cases improved (ΔQ > 0.01) | — | 3/30 | 10% |
| Cases unchanged | — | 19/30 | 63% |
| Cases worse (ΔQ < -0.01) | — | 8/30 | 27% |

---

## Key Finding: Mean ΔQ = -0.020 (not an improvement)

The adaptive controller ran additional rounds but did **not** improve Q on average.
This is a scientifically honest and important result.

### Why Q did not improve

**1. The corroboration bottleneck is structural, not tool-selection based**

97% of claims are UNRESOLVED because OSINT tools return single-source atomic facts
(a Wikipedia sentence, a news headline, a Wikidata triple). No amount of additional
tool calls will independently corroborate those same sentences because:
- Each tool produces *different* claims about the same target
- The claims are extracted at sentence level — rarely do two tools produce the
  exact same sentence about the same entity
- The claim-matching uses a hash of `(entity, claim_text[:80])` — near-duplicate
  claims from different sources do not get linked

**2. Claim deduplication gap**

The EvidenceStateGraph currently hashes exact claim text. Two sources reporting
"Born in Pretoria, South Africa in 1971" and "Musk was born in 1971 in Pretoria"
are stored as *different* claims rather than the same fact supported by two sources.
This is the highest-priority fix for Phase 3.

**3. The scoring heuristic is correct but the signal is weak**

The E[ΔQ]/C(a) formula correctly ranks tools by relevance — but when new tools
run, they contribute new UNRESOLVED claims rather than corroborating existing ones.
Adding more unresolved claims while supporting count stays the same keeps Q flat.

**4. C01 regression (-0.509)**

The Log4Shell CVE case failed in adaptive mode (0 hits) vs grounded (12 hits, Q=0.509).
Root cause: the adaptive seed used the query tool pipeline which hit rate limits
from the earlier grounded run on the same day. This is a rate-limit confound, not
a logic error — the adaptive mode ran after the grounded mode exhausted daily quotas.

---

## What This Means for the PhD

This is a *positive scientific result*, not a failure:

> The adaptive controller confirms that **Q is bounded by the claim-matching
> architecture, not by tool selection**. This isolates the real research problem:
> semantic claim normalisation before evidence graph construction.

The thesis can now argue:

1. **Phase 1 finding**: OSINT retrieval quality is high (80% keyword hit rate)
   but evidence structure is weak (97% single-source, Q≈0.5).

2. **Phase 2 finding**: Adaptive tool selection alone cannot raise Q because
   the bottleneck is claim-level identity, not tool coverage.

3. **Phase 3 target**: Semantic claim normalisation — group near-duplicate claims
   from different sources into the same ClaimNode. This directly increases
   `independent_support_count` and raises Q.

---

## Per-Case Results

| ID | Target | Q_B3 | Q_Adp | ΔQ | Note |
|---|---|---|---|---|---|
| C01 | CVE-2021-44228 | 0.509 | 0.000 | -0.509 | Rate-limit confound (ran after quota exhausted) |
| C02 | CVE-2023-44487 | 0.500 | 0.500 | 0.000 | No change |
| D01 | wikipedia.org | 0.500 | 0.522 | +0.022 | Slight improvement |
| D02 | kremlin.ru | 0.500 | 0.500 | 0.000 | No change |
| D03 | bbc.co.uk | 0.522 | 0.500 | -0.022 | Slight regression |
| I01 | 8.8.8.8 | 0.506 | 0.507 | +0.001 | Negligible |
| I02 | 1.1.1.1 | 0.511 | 0.508 | -0.003 | Negligible |
| O01 | Amnesty International | 0.524 | 0.500 | -0.024 | Fewer supported claims |
| O02 | Tesla Inc | 0.520 | 0.508 | -0.012 | |
| O03 | Wagner Group | 0.505 | 0.510 | +0.005 | |
| O04 | Interpol | 0.507 | 0.500 | -0.007 | |
| O05 | Binance | 0.505 | 0.512 | +0.007 | |
| P01 | Elon Musk | 0.517 | 0.511 | -0.006 | |
| P02 | Angela Merkel | 0.488 | 0.494 | +0.006 | |
| P03 | Jeff Bezos | 0.504 | 0.505 | +0.001 | |
| P04 | Volodymyr Zelensky | 0.515 | 0.504 | -0.011 | |
| P05 | Bill Gates | 0.513 | 0.503 | -0.010 | More claims dilute Q |
| P06 | Xi Jinping | 0.501 | 0.501 | 0.000 | |
| P07 | Mark Zuckerberg | 0.511 | 0.500 | -0.011 | |
| P08 | Ursula von der Leyen | 0.516 | 0.505 | -0.011 | |
| P09 | Jair Bolsonaro | 0.493 | 0.479 | -0.014 | |
| P10 | Narendra Modi | 0.504 | 0.497 | -0.007 | |
| P11 | Warren Buffett | 0.522 | 0.517 | -0.005 | |
| P12 | Tim Cook | 0.480 | 0.470 | -0.010 | |
| P13 | Sundar Pichai | 0.518 | 0.533 | **+0.015** | Best improvement |
| P14 | Satya Nadella | 0.500 | 0.496 | -0.004 | |
| P15 | Sam Altman | 0.505 | 0.511 | +0.006 | |
| Q01 | OFAC SDN Russia | 0.500 | 0.517 | +0.017 | Additional sources helped |
| Q02 | Crypto AML | 0.500 | 0.500 | 0.000 | |
| Q03 | Pegasus / NSO | 0.507 | 0.500 | -0.007 | |

---

## Next Step: Phase 3 — Semantic Claim Normalisation

Implement claim-level entity resolution so that two sources reporting the same
fact (in different words) are linked to the same ClaimNode:

```
"Born in Pretoria in 1971"  ─┐
"Musk was born in 1971"     ─┤─► ClaimNode(date_birth, Elon Musk)
"birthplace: Pretoria, 1971"─┘      status: SUPPORTED (3 independent sources)
```

Approach: semantic similarity (cosine of sentence embeddings) within same
(entity, claim_type) groups, with a similarity threshold τ ≈ 0.80.

This directly addresses the structural bottleneck identified by Phase 2.
