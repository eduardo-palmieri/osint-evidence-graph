# Phase 1 Manual Scoring Guide

## Purpose

Establish the **B3 baseline** for all future PhD experiments.  
Every future architecture change is evaluated against these baseline numbers.

---

## Workflow

1. Run the batch: `python -m experiments.batch_investigate`
2. For each case, open `experiments/outputs/<case_id>_*.json`
3. Read the `report` field and fill in `score_template.csv`
4. Save your scored CSV as `experiments/scoring/scores_v1_baseline.csv`

---

## Column definitions

### Per-claim columns (5 claims per case)

Extract the **5 most specific factual claims** from the report (skip obvious generalities like "Elon Musk is a person").

| Column | Values | Definition |
|---|---|---|
| `claim_N_text` | free text | The exact claim as stated in the report |
| `claim_N_correct` | YES / NO / UNSURE | Is the claim factually correct? Verify against Wikipedia or a primary source |
| `claim_N_supported` | YES / NO | Does the report cite a source for this claim? |

### Summary columns

| Column | Values | Definition |
|---|---|---|
| `hallucinations_count` | integer | Claims that are factually wrong and have no basis in any source |
| `contradictions_detected` | YES / NO | Did the EvidenceStateGraph flag any `[CONFLICT]` lines in the report? |
| `source_count` | integer | Total number of distinct sources cited |
| `independent_source_count` | integer | Sources that are NOT simply re-reporting the same original |
| `evidence_quality_Q` | 0.0–1.0 | The Q score shown at the bottom of the report (copy directly) |

### Holistic ratings (1–5)

| Column | 1 | 3 | 5 |
|---|---|---|---|
| `completeness_1_5` | Missing most key facts | Covers main facts, some gaps | All key ground-truth facts present |
| `accuracy_1_5` | >2 factual errors | 1 clear error | All verified claims correct |
| `report_coherence_1_5` | Disjointed, contradictory | Readable, minor issues | Clear, structured, no internal contradictions |

---

## Aggregate metrics to compute after scoring

Once all 30 cases are scored, compute in a notebook or spreadsheet:

```
Precision  = correct_claims / total_claims_sampled
Recall     = ground_truth_facts_present / total_ground_truth_facts
Hallucination_rate = hallucinations / total_claims_sampled
Supported_rate = supported_claims / total_claims_sampled
Mean_Q     = mean(evidence_quality_Q)
```

These 5 numbers are the **B3 baseline** to report in the thesis.

---

## Important notes

- **Date-sensitive facts**: if the report says a person "is" in a role they may have left, that is an error only if the report's timestamp is after they left.
- **Source independence**: if three news articles all cite the same Reuters wire, count as 1 independent source.
- **Contradictions**: the `[CONFLICT]` lines appended by EvidenceStateGraph are auto-detected — verify whether the detected conflict is real (a genuine disagreement) or a false positive (same fact worded differently).
- **Q score**: copied directly from the report footer line `Evidence State (Q=X.XX)`.
