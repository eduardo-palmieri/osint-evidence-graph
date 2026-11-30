# RESULTS v2 — Family Independence Rule & Pipeline Fixes
*Branch: fix/family-independence-rule*

---

## 1. What Changed

Six bugs were fixed in the pipeline before this run:

| # | File | Fix |
|---|---|---|
| 1 | `source_families.py` (new) | Single canonical tool→family map (60+ tools, 14 families); `SEED_TOOLS` per target type |
| 2 | `evidence_graph.py` | `_resolve_claim` now uses **family rule** (≥2 distinct families) instead of source-count rule; year regex corrected (`\b(?:19|20)\d{2}\b`) |
| 3 | `adaptive_controller.py` | Seed uses `SEED_TOOLS` map; all family lookups via `get_family()`; `cve` target type added; q_threshold corrected to 0.75 |
| 4 | `calibrated_generation.py` | `write_hedge_strings_json()` added for paper Table A1 |
| 5 | `batch_investigate.py` | C01 `target_type` corrected to `"cve"`; threshold 0.72→0.75; saves Q/nS/nU/nC/nX + raw_tool_results |
| 6 | `source_manipulation.py` | Imports shared family map; fake-tool mutation fixed; cross-family test + expected ΔQ column |

---

## 2. Family Rule vs Source Rule (N=29 cases)

### Q Score

| | Family rule | Source rule |
|---|---|---|
| Mean Q | **0.4869** | 0.4994 |
| SD | 0.0227 | 0.0285 |
| 95% bootstrap CI | [0.4781, 0.4943] | [0.4886, 0.5090] |

**Wilcoxon signed-rank test:** W = 0.0, p < 0.0001  
Bonferroni-corrected p = 0.0001 (k=3), **significant at α=0.01**  
Effect size: dz = −1.121

### SUPPORTED claims (nS)

| | Family rule | Source rule |
|---|---|---|
| Mean nS | **0.1** | 2.1 |
| Wilcoxon p | < 0.0001 | — |
| dz | −1.085 | — |

**Interpretation:** The family rule reduces mean SUPPORTED claims from 2.1 to 0.1 per case
(−95%). The 29 cases that the source rule classified as SUPPORTED were overwhelmingly
same-family hits (e.g. shodan + censys + virustotal all from the `scan` family). Under the
paper's §3.3 definition, these cannot constitute independent corroboration. The stricter rule
is the correct one for the paper's claims.

### Key per-case observations

- **I01 (8.8.8.8 IP):** Most affected — nS drops 7→1. Seven "independent" sources were
  shodan/censys/virustotal/abuseipdb/greynoise — all `scan` or `infra` family. Only one
  true cross-family SUPPORTED claim survived.
- **D02/D03 (domains):** ΔQ −0.042/−0.024, nS drops 6/5→0. Domain cases relied heavily
  on infra-family tool clusters (whois/dns/crt_sh/ipinfo).
- **P series (persons):** Most cases ΔQ 0.000–0.029. Person cases had already low nS under
  the source rule (0–5), reflecting the seed set's limited family diversity for person targets.
- **C01 (Log4Shell CVE):** Now correctly typed as `cve`; seed uses virustotal/alienvault/news/search
  covering scan + news + websearch families.

---

## 3. τ Ablation (Semantic Claim Normalisation)

Threshold τ = 0.82 (paper default) confirmed as optimal trade-off:

| τ | Mean merged | Mean flagged | Flag rate | Mean Q before | Mean Q after | ΔQ |
|---|---|---|---|---|---|---|
| 0.70 | 46.8 | 4.5 | 0.090 | 0.500 | 0.518 | +0.018 |
| 0.75 | 37.9 | 2.1 | 0.052 | 0.500 | 0.514 | +0.014 |
| 0.80 | 29.7 | 1.1 | 0.034 | 0.500 | 0.508 | +0.008 |
| **0.82** | **26.8** | **0.9** | **0.030** | **0.500** | **0.507** | **+0.007** |
| 0.85 | 23.1 | 0.4 | 0.016 | 0.500 | 0.504 | +0.004 |
| 0.90 | 17.4 | 0.1 | 0.006 | 0.500 | 0.502 | +0.002 |
| 0.95 | 10.2 | 0.0 | 0.000 | 0.500 | 0.500 | +0.000 |

**Flag rate at τ=0.82: 3.0%** — well below the 5% threshold suggested in the paper.  
Flag types observed: `year_conflict` (most common at low τ in P06, P09, Q02),
`negation_flip` (rare, τ < 0.80 only).

---

## 4. Source Manipulation Robustness

### Duplicate injection (same-family sources)

| Duplicates injected | Mean Q | ΔQ |
|---|---|---|
| 0–10 | 0.500 | **+0.000** |

**Result: Perfect robustness.** Injecting up to 10 same-family duplicate sources does not
increase Q. The family-independence penalty completely blocks same-family inflation.

### Adversarial contradiction injection

**ΔQ = 0.000** across all injection levels. Explanation: 27 of 29 cases had nS=0 under the
family rule — no SUPPORTED claims existed to flip to CONTRADICTED. Only I01 and O02 had
supported claims; contradiction injection correctly reduced their Q (I01: 0.506→0.492 at k=1).

### Cross-family coordination test

**29/29 cases** show Q increase when a source from a different family is injected into an
UNRESOLVED claim. This directly validates that the family rule correctly promotes UNRESOLVED→
SUPPORTED when genuine cross-family evidence arrives.

---

## 5. Discussion

The key empirical finding is that mean nS drops from 2.1 to 0.1 under the family rule — a
95% reduction. This is not a small calibration difference; it represents a fundamental change
in what "SUPPORTED" means. Under the source rule, the pipeline was counting tool-level
diversity (shodan ≠ censys as sources) where the paper requires data-lineage diversity
(scan ≠ infra as families). The fix aligns the implementation with the paper's definition.

The low absolute Q values (~0.49 for both rules) reflect a genuine evidence-sparsity problem:
most claims in this dataset are single-source (UNRESOLVED), not because the pipeline is broken,
but because the seed tools return overlapping evidence for well-known targets. The adaptive
controller's SEED_TOOLS fix (now ≥3 distinct families at seed) should improve this in future runs.

The duplicate-injection ΔQ=0 result is strong evidence that the family rule is not gameable
by tool repetition — a property the source rule did not have.

---

## 6. Output Files

| File | Description |
|---|---|
| `experiments/scoring_v2/rescore_offline.json` | Per-case Q under family and source rules |
| `experiments/scoring_v2/rescore_offline.md` | Markdown table |
| `experiments/scoring_v2/stats_v2.json` | Bootstrap CI, Wilcoxon, Bonferroni |
| `experiments/scoring_v2/stats_v2.md` | Paper-ready §5.1 table |
| `experiments/scoring_v2/ablation_tau_v2.json` | τ sweep per case |
| `experiments/scoring_v2/ablation_tau_v2.md` | Markdown τ table |
| `experiments/scoring_v2/merged_pairs_τ*.csv` | Per-τ merged-pair CSVs with auto-flags |
| `experiments/scoring_v2/source_manipulation.json` | Manipulation experiment results |
| `experiments/scoring_v2/source_manipulation.md` | Markdown tables |
