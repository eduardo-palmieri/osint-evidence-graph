# Cover Letter — Submission to Computers & Security (COSE)

**Manuscript title:** Evidence-Grounded OSINT Report Generation with Corroboration-Aware Evidence Graphs and Semantic Claim Normalisation

**Journal:** Computers & Security (Elsevier)

---

Dear Editor,

We submit for consideration the manuscript titled "Evidence-Grounded OSINT Report Generation with Corroboration-Aware Evidence Graphs and Semantic Claim Normalisation."

**Contribution.** Open-source intelligence (OSINT) investigation increasingly relies on large language models to synthesise information from multiple sources into actionable reports. A critical unresolved problem is that such reports cannot distinguish claims corroborated by independent sources from claims that rest on a single source repeated across tools — leading to overconfident assessments and undetected contradictions. Our work addresses this directly by introducing:

1. An **Evidence State Graph (ESG)** that tracks claim provenance at the source-family level, implementing a family independence rule (§3.3) that requires corroboration from ≥2 distinct data families to classify a claim as SUPPORTED — preventing same-family tool pairs (e.g. two scanning tools) from inflating evidence quality.
2. **Semantic claim normalisation** using dense embeddings (BAAI/bge-base-en-v1.5, τ=0.82) to merge cross-source paraphrases before corroboration scoring, reducing spurious UNRESOLVED claims and raising evidence quality Q by a statistically significant margin (ΔQ=+0.038, p<0.001).
3. A **calibrated generation layer** that injects Q-tier–conditioned hedge vocabulary into the report-generation prompt, grounding report language in the actual certainty of the evidence.
4. A **30-case public benchmark** with ground-truth facts across 8 target types (persons, domains, IPs, CVEs, organisations, queries), together with fully reproducible offline scoring scripts.

**Empirical results.** Semantic normalisation is the sole statistically significant driver of Q improvement across a 2×2 factorial design (normalisation × adaptive tool selection). The corrected family independence rule eliminates a systematic over-counting bias present in source-level implementations (nS drop 92.9%, Bonferroni p=0.0002, dz=−0.849). Source manipulation experiments confirm robustness to same-family duplicate injection (ΔQ=0.000 at all levels) and correct penalisation of adversarial contradictions.

**Reproducibility.** All pipeline code, benchmark cases, and experimental results (scoring JSONs, τ ablation CSVs, statistical outputs) are publicly available at:

> https://github.com/eduardo-palmieri/osint-evidence-graph

**AI tool disclosure.** In accordance with Elsevier's guidelines on the use of AI and AI-assisted technologies, we disclose that AI writing assistance tools were used during the preparation of portions of this manuscript. The authors take full responsibility for the integrity of the work and the accuracy of all results reported.

**Suggested reviewers.** We suggest reviewers with expertise in: (1) NLP-based information extraction and claim verification; (2) OSINT and threat intelligence systems; (3) evidence-based reasoning and knowledge graph construction.

We confirm that this manuscript has not been published elsewhere and is not under consideration by another journal. All authors have approved the manuscript and agree with its submission.

Yours sincerely,

Eduardo Palmieri
