# OSINT Evidence Graph

Evidence-grounded OSINT report generation with corroboration-aware evidence graphs and semantic claim normalisation.

## Overview

This repository accompanies the paper:

> **"Evidence-grounded OSINT report generation with corroboration-aware evidence graphs and semantic claim normalisation"**
> Elsevier Computers & Security (COSE), draft 2026.

The pipeline investigates a target (person, IP, domain, CVE, organisation, etc.), collects evidence from multiple OSINT tools, constructs a directed evidence graph, scores claims by cross-family corroboration, and generates calibrated natural-language reports.

## Key components

| Module | Description |
|---|---|
| `osint_api/services/evidence_graph.py` | `EvidenceStateGraph` — directed graph over claims, sources, and entities; implements the family-independence rule (§3.3) |
| `osint_api/services/source_families.py` | Canonical `TOOL_FAMILIES` map (60+ tools → 14 families) and `SEED_TOOLS` per target type (§4.2) |
| `osint_api/services/adaptive_controller.py` | Adaptive tool-selection loop; seeds from `SEED_TOOLS`; iterates until Q threshold met |
| `osint_api/services/calibrated_generation.py` | Q-calibrated hedging tiers injected into the report-generation prompt |
| `experiments/batch_investigate.py` | 30-case benchmark batch runner |
| `experiments/rescore_offline.py` | Offline A/B rescore: family rule vs source rule |
| `experiments/compute_stats_v2.py` | Bootstrap CI, Wilcoxon signed-rank, Bonferroni correction |
| `experiments/ablation_tau_v2.py` | τ ablation over semantic claim-normalisation threshold |
| `experiments/source_manipulation.py` | Duplicate-injection and cross-family robustness tests |

## Family independence rule

A claim is **SUPPORTED** iff it has corroborating sources from ≥2 distinct *families* and no contradicting sources. Families group tools that draw from substantially the same underlying data (e.g. `shodan`, `censys`, and `virustotal` all belong to the `scan` family and cannot independently corroborate a claim).

```
CONTRADICTED  > SUPPORTED (≥2 families, no contradiction)
             > UNRESOLVED (≥1 source, <2 families)
             > UNSUPPORTED (no sources)
```

Quality score: `Q = max(0, (1·nS + 0.5·nU − 0.2·nC) / n)`

## Results summary (N=29 cases)

| Metric | Family rule | Source rule |
|---|---|---|
| Mean Q | 0.4869 | 0.4994 |
| Mean nS (SUPPORTED claims) | 0.1 | 2.1 |
| Wilcoxon W | 0.0 | — |
| p (Bonferroni-corrected) | 0.0001 | — |
| Effect size dz | −1.121 | — |

The family rule reduces SUPPORTED claims by **95%** vs the source-level rule, confirming that the prior implementation was over-counting same-family tool pairs as independent corroboration.

See [`experiments/RESULTS_v2.md`](experiments/RESULTS_v2.md) for the full results write-up.

## Setup

```powershell
python -m venv venv311
.\venv311\Scripts\Activate.ps1
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and fill in your API keys. The `.env` file is gitignored and must never be committed.

## Running the benchmark

```powershell
# Full 30-case batch (makes live API calls)
.\venv311\Scripts\python.exe -m experiments.batch_investigate

# Offline rescore from stored outputs (no API calls)
.\venv311\Scripts\python.exe -m experiments.rescore_offline
.\venv311\Scripts\python.exe -m experiments.compute_stats_v2
.\venv311\Scripts\python.exe -m experiments.ablation_tau_v2
.\venv311\Scripts\python.exe -m experiments.source_manipulation
```

## Tests

```powershell
.\venv311\Scripts\python.exe -m pytest osint_api/tests/ -x -q
```

## License

MIT
