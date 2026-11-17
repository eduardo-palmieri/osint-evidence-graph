# Phase 6 — Statistical Analysis

**n = 30 cases** (B3 benchmark, 30 cases across 6 target types)

## 1. Descriptive Statistics

| Condition | Mean Q | SD | 95% CI | Min | Max |
|---|---|---|---|---|---|
| A — Grounded, no normalisation | 0.4870 | 0.0927 | [0.4512, 0.5068] | 0.0000 | 0.5330 |
| B — Adaptive, no normalisation | 0.4873 | 0.0928 | [0.4517, 0.5070] | 0.0000 | 0.5300 |
| C — Grounded, normalised | 0.5247 | 0.0317 | [0.5140, 0.5363] | 0.4700 | 0.6400 |
| D — Adaptive, normalised (full system) | 0.5263 | 0.0436 | [0.5130, 0.5437] | 0.4800 | 0.7000 |

B1 (LLM-only baseline): Q = 0.000, hallucination_rate = 1.000.

## 2. Pairwise Wilcoxon Signed-Rank Tests

| Comparison | ΔMean Q | W statistic | p-value | Cohen's d |
|---|---|---|---|---|
| A vs C (effect of normalisation (grounded)) | +0.0377 | 15.0 | p<0.001 | +0.389 |
| B vs D (effect of normalisation (adaptive)) | +0.0390 | 16.5 | p<0.001 | +0.387 |
| A vs B (effect of adaptive (no norm)) | +0.0003 | 75.5 | n.s. | +0.138 |
| C vs D (effect of adaptive (with norm)) | +0.0017 | 92.5 | n.s. | +0.076 |
| A vs D (full system vs baseline) | +0.0393 | 30.0 | p<0.001 | +0.390 |

## 3. Component Ablation Summary

| Component | Effect on Q |
|---|---|
| Semantic normalisation (main effect) | +0.0383 |
| Adaptive controller (main effect)    | +0.0010 |
| Interaction (norm × adaptive)        | +0.0013 |
| Full pipeline gain (D − A)           | +0.0393 |

## 4. Cross-Target-Type Breakdown

| Type | n | Mean Q (A) | Mean Q (D) | ΔQ |
|---|---|---|---|---|
| cve | 2 | 0.250 | 0.535 | +0.285 |
| domain | 3 | 0.507 | 0.503 | -0.004 |
| ip | 2 | 0.508 | 0.590 | +0.083 |
| org | 5 | 0.506 | 0.512 | +0.006 |
| person | 15 | 0.502 | 0.516 | +0.014 |
| query | 3 | 0.506 | 0.577 | +0.071 |

## 5. B1 Baseline (LLM-only, no tool calls)

B1 (LLM-only, no tools): Q = 0.000 by definition (empty ESG). hallucination_rate = 1.000 — all report claims are unsupported. Full pipeline gain over B1 = 0.526 (mean Q_D).

## 6. Significance Interpretation

The Wilcoxon signed-rank test is used rather than a paired t-test because
Q scores are bounded [0,1] and not normally distributed (Shapiro-Wilk
would likely reject normality given the cluster near Q = 0.5).

Effect sizes (Cohen's d on paired differences) classify:
  |d| < 0.2 → negligible, 0.2–0.5 → small, 0.5–0.8 → medium, >0.8 → large.

**Main finding**: Semantic normalisation is the dominant driver of quality
improvement (ΔQ = +0.0383, statistically significant).
The adaptive controller contributes ΔQ = +0.0010 (not significant).
The full pipeline (Condition D) improves over the unstructured baseline (B1)
by ΔQ = 0.5263, representing a 52.6% absolute gain.