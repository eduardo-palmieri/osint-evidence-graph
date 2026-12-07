# Threshold Ablation Study v2 (τ sweep)

**Cases:** 29 | **τ values:** [0.7, 0.75, 0.8, 0.82, 0.85, 0.9, 0.95]

## Results

| τ | Mean merged | Mean flagged | Flag rate | Mean Q before | Mean Q after | ΔQ |
|---|---|---|---|---|---|---|
| 0.70 | 42.4 | 8.2 | 0.054 | 0.501 | 0.517 | +0.016 |
| 0.75 | 34.6 | 3.9 | 0.042 | 0.501 | 0.512 | +0.011 |
| 0.80 | 27.8 | 2.5 | 0.039 | 0.501 | 0.507 | +0.006 |
| 0.82 | 24.9 | 1.8 | 0.032 | 0.501 | 0.507 | +0.006 |
| 0.85 | 21.6 | 0.9 | 0.022 | 0.501 | 0.504 | +0.004 |
| 0.90 | 15.7 | 0.3 | 0.013 | 0.501 | 0.502 | +0.001 |
| 0.95 | 8.8 | 0.1 | 0.008 | 0.501 | 0.501 | +0.001 |

## Auto-Flag Heuristics

A merged pair is flagged when:
- The two claim texts contain **different 4-digit years** (year_conflict)
- One text contains a negation word (not/no/never) and the other does not (negation_flip)

Flag rate = flagged_pairs / total_merged_pairs. High flag rates at low τ indicate over-merging.

## CSV Files

Per-τ merged-pair CSVs written to `experiments/scoring_v2/merged_pairs_τ*.csv`.
Each row is one merged pair with similarity score, flags, and both claim texts.