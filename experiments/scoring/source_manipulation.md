# Source Manipulation Experiment

**Cases:** 5 | **Injection levels:** [0, 1, 2, 5, 10]

## Duplicate Injection

Same tool (same source family) repeated N times — Q should be stable.

| Duplicates injected | Mean Q | ΔQ vs 0 |
|---|---|---|
| 0 | 0.501 | +0.000 |
| 1 | 0.501 | +0.000 |
| 2 | 0.501 | +0.000 |
| 5 | 0.501 | +0.000 |
| 10 | 0.501 | +0.000 |

## Adversarial Contradiction Injection

Contradicting source injected into N previously-supported claims — Q should decrease.

| Contradictions injected | Mean Q | ΔQ vs 0 |
|---|---|---|
| 0 | 0.501 | +0.000 |
| 1 | 0.499 | -0.002 |
| 2 | 0.499 | -0.002 |
| 5 | 0.499 | -0.002 |
| 10 | 0.499 | -0.002 |

## Interpretation

**Duplicate robustness:** ΔQ from maximum duplicate injection = +0.000. A value near 0 confirms the source-independence penalty is working correctly.

**Contradiction sensitivity:** ΔQ from maximum contradiction injection = -0.002. A negative value confirms the pipeline correctly penalises contradicted claims.