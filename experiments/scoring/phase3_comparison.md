# Phase 3 Results: Semantic Claim Normalisation

**Date:** 2026-11-16  
**Runs:** 30 cases (grounded + semantic normalisation)

---

## Aggregate Comparison

| Metric | B3 Baseline | Phase 3 (normalised) | Δ |
|---|---|---|---|
| Mean Q | 0.504 | 0.525 | +0.021 |
| Total merged claims | — | 604 | — |
| Cases improved (ΔQ > 0.01) | — | 14/29 | 48% |
| Cases unchanged | — | 14/29 | 48% |
| Cases worse (ΔQ < -0.01) | — | 1/29 | 3% |

---

## Per-Case Results

| ID | Target | Q_B3 | Q_P3 | ΔQ | Merged | Note |
|---|---|---|---|---|---|---|
| C01 | CVE-2021-44228 Log4Shell  | — | 0.530 | — | 20 | Missing data |
| C02 | CVE-2023-44487 HTTP/2 Rap | 0.500 | 0.560 | +0.060 | 12 | **+0.06** |
| D01 | wikipedia.org | 0.522 | 0.530 | +0.008 | 10 |  |
| D02 | kremlin.ru | 0.500 | 0.500 | +0.000 | 9 | No change |
| D03 | bbc.co.uk | 0.500 | 0.500 | +0.000 | 10 | No change |
| I01 | 8.8.8.8 | 0.507 | 0.560 | +0.053 | 17 | **+0.053** |
| I02 | 1.1.1.1 | 0.508 | 0.570 | +0.062 | 20 | **+0.062** |
| O01 | Amnesty International | 0.500 | 0.510 | +0.010 | 12 |  |
| O02 | Tesla Inc | 0.508 | 0.510 | +0.002 | 29 | No change |
| O03 | Wagner Group | 0.510 | 0.520 | +0.010 | 12 |  |
| O04 | Interpol | 0.500 | 0.500 | +0.000 | 17 | No change |
| O05 | Binance | 0.512 | 0.500 | -0.012 | 28 | -0.012 |
| P01 | Elon Musk | 0.511 | 0.520 | +0.009 | 21 |  |
| P02 | Angela Merkel | 0.494 | 0.500 | +0.006 | 27 |  |
| P03 | Jeff Bezos | 0.505 | 0.520 | +0.015 | 23 | **+0.015** |
| P04 | Volodymyr Zelensky | 0.504 | 0.520 | +0.016 | 23 | **+0.016** |
| P05 | Bill Gates | 0.503 | 0.520 | +0.017 | 18 | **+0.017** |
| P06 | Xi Jinping | 0.501 | 0.520 | +0.019 | 25 | **+0.019** |
| P07 | Mark Zuckerberg | 0.500 | 0.510 | +0.010 | 15 |  |
| P08 | Ursula von der Leyen | 0.505 | 0.510 | +0.005 | 28 |  |
| P09 | Jair Bolsonaro | 0.479 | 0.520 | +0.041 | 26 | **+0.041** |
| P10 | Narendra Modi | 0.497 | 0.490 | -0.007 | 16 |  |
| P11 | Warren Buffett | 0.517 | 0.550 | +0.033 | 48 | **+0.033** |
| P12 | Tim Cook | 0.470 | 0.470 | +0.000 | 22 | No change |
| P13 | Sundar Pichai | 0.533 | 0.570 | +0.037 | 26 | **+0.037** |
| P14 | Satya Nadella | 0.496 | 0.520 | +0.024 | 30 | **+0.024** |
| P15 | Sam Altman | 0.511 | 0.530 | +0.019 | 18 | **+0.019** |
| Q01 | OFAC SDN List Russia sanc | 0.517 | 0.640 | +0.123 | 18 | **+0.123** |
| Q02 | cryptocurrency money laun | 0.500 | 0.530 | +0.030 | 12 | **+0.03** |
| Q03 | Pegasus spyware NSO Group | 0.500 | 0.510 | +0.010 | 12 |  |

---

## Interpretation

Phase 3 mean ΔQ = +0.021 vs Phase 2 mean ΔQ = -0.020.

Semantic deduplication merged a total of **604 duplicate claims** across all cases.
Each merged pair transforms two UNRESOLVED claims (each contributing 0.5 to Q)
into one SUPPORTED claim (contributing 1.0 to Q) if from independent sources,
raising Q by approximately (1.0 - 0.5) / total_claims per merge.

### Thesis narrative

1. **B3 baseline**: Mean Q=0.507; 97.2% unresolved (single-source facts).
2. **Phase 2** (adaptive tool selection): Mean Q=0.487; ΔQ=-0.020.
   Finding: bottleneck is claim identity, not tool coverage.
3. **Phase 3** (semantic normalisation): Mean Q=0.525; ΔQ=+0.021.
   Finding: merging near-duplicate claims across sources raises independent corroboration,
   directly increasing the SUPPORTED claim count and Q score.