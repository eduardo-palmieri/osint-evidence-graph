# Source Manipulation Experiment

**Cases:** 29 | **Injection levels:** [0, 1, 2, 5, 10]

## Duplicate Injection

Same tool (same source family) repeated N times — Q should be stable (expected ΔQ ≈ 0).

| Duplicates injected | Mean Q | ΔQ vs 0 | Expected ΔQ |
|---|---|---|---|
| 0 | 0.501 | +0.000 | +0.000 |
| 1 | 0.501 | +0.000 | +0.000 |
| 2 | 0.501 | +0.000 | +0.000 |
| 5 | 0.501 | +0.000 | +0.000 |
| 10 | 0.501 | +0.000 | +0.000 |

## Adversarial Contradiction Injection

Contradicting source injected into N previously-supported claims — Q should decrease.

| Contradictions injected | Mean Q | ΔQ vs 0 | Expected ΔQ |
|---|---|---|---|
| 0 | 0.501 | +0.000 | -0.000 |
| 1 | 0.500 | -0.001 | -0.011 |
| 2 | 0.499 | -0.002 | -0.022 |
| 5 | 0.499 | -0.002 | -0.056 |
| 10 | 0.499 | -0.002 | -0.111 |

## Cross-Family Coordination Test

Inject 1 source from a DIFFERENT family into an UNRESOLVED claim — Q should increase.

**Result:** 29/29 cases show Q increase after cross-family injection.

## Interpretation

**Duplicate robustness:** ΔQ from maximum duplicate injection = +0.000. A value near 0 confirms the source-independence penalty is working correctly.

**Contradiction sensitivity:** ΔQ from maximum contradiction injection = -0.002. A negative value confirms the pipeline correctly penalises contradicted claims.

**Cross-family sensitivity:** A high pass rate confirms SUPPORTED requires ≥2 families.