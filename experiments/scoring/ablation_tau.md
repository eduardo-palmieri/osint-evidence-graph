# Phase 5 — Threshold Ablation Study (τ sweep)

**Cases:** 5 (grounded, claim_graph stored)
**Thresholds:** 0.7, 0.75, 0.8, 0.82, 0.85, 0.9, 0.95

## Results

| τ | Mean Q | Total merges | False-merge proxy | Precision proxy |
|---|---|---|---|---|
| 0.70 | 0.522 | 193 | 0 | 1.000 |
| 0.75 | 0.523 | 154 | 0 | 1.000 |
| 0.80 | 0.523 | 112 | 0 | 1.000 |
| 0.82 | 0.520 | 101 | 0 | 1.000 |
| 0.85 | 0.516 | 84 | 0 | 1.000 |
| 0.90 | 0.509 | 60 | 0 | 1.000 |
| 0.95 | 0.507 | 31 | 0 | 1.000 |

**False-merge proxy:** merged nodes where the same tool appears on both
supporting and contradicting sides after the merge.
**Precision proxy:** 1 − (false_merges / total_merges).

**Recommended τ** (highest Q with precision ≥ 0.90): **0.75**

## Interpretation

Lower τ → more merges → higher Q but lower precision (more false positives).
Higher τ → fewer merges → lower Q but higher precision (conservative).

The precision floor of 0.90 means we accept at most 1 false merge per 10.
τ = 0.82 (used in Phases 3–4) is validated here against the precision floor.
If the recommended τ differs, re-run Phases 3–4 with the updated threshold.