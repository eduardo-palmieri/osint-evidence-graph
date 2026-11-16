# B3 Baseline Metrics — v1.0

**Date:** 2026-11-13  
**Cases:** 30  
**Mode:** grounded  

## Aggregate

| Metric | Value |
|---|---|
| Mean Q (evidence sufficiency) | **0.487** |
| Auto keyword hit rate | **64.6%** (42/65) |
| Tool success rate | **65.8%** |
| Mean investigation duration | **91.3s** |
| Supported claim rate | **1.9%** (59/3073) |
| Unresolved claim rate | **97.3%** |
| Contradiction rate | **0.8%** |

## Per-Case Results

| ID | Target | Type | Q | Auto | Hits | Tools OK/All | Time(s) |
|---|---|---|---|---|---|---|---|
| C01 | CVE-2021-44228 Log4Shell Apach | query | 0.0 | 3/3 | 0 | 5/16 | 18.03 |
| C02 | CVE-2023-44487 HTTP/2 Rapid Re | query | 0.5 | 1/1 | 6 | 10/16 | 54.28 |
| D01 | wikipedia.org | domain | 0.522 | 1/1 | 47 | 21/27 | 126.77 |
| D02 | kremlin.ru | domain | 0.5 | 0/1 | 36 | 21/27 | 125.94 |
| D03 | bbc.co.uk | domain | 0.5 | 1/1 | 37 | 20/27 | 132.41 |
| I01 | 8.8.8.8 | ip | 0.507 | 0/3 | 15 | 13/17 | 191.05 |
| I02 | 1.1.1.1 | ip | 0.508 | 0/1 | 13 | 13/17 | 125.09 |
| O01 | Amnesty International | org | 0.5 | 0/2 | 34 | 16/20 | 28.61 |
| O02 | Tesla Inc | org | 0.508 | 0/3 | 29 | 16/20 | 31.45 |
| O03 | Wagner Group | org | 0.51 | 3/3 | 33 | 17/20 | 25.3 |
| O04 | Interpol | org | 0.5 | 2/2 | 40 | 16/20 | 56.56 |
| O05 | Binance | org | 0.512 | 2/2 | 42 | 16/20 | 32.44 |
| P01 | Elon Musk | person | 0.511 | 3/3 | 47 | 31/50 | 130.53 |
| P02 | Angela Merkel | person | 0.494 | 3/3 | 47 | 33/50 | 115.45 |
| P03 | Jeff Bezos | person | 0.505 | 0/2 | 32 | 32/50 | 101.14 |
| P04 | Volodymyr Zelensky | person | 0.504 | 0/3 | 41 | 32/50 | 119.77 |
| P05 | Bill Gates | person | 0.503 | 3/3 | 44 | 32/50 | 97.73 |
| P06 | Xi Jinping | person | 0.501 | 3/3 | 51 | 32/50 | 89.89 |
| P07 | Mark Zuckerberg | person | 0.5 | 2/2 | 31 | 31/50 | 86.05 |
| P08 | Ursula von der Leyen | person | 0.505 | 1/3 | 40 | 30/50 | 92.34 |
| P09 | Jair Bolsonaro | person | 0.479 | 3/3 | 43 | 30/49 | 217.09 |
| P10 | Narendra Modi | person | 0.497 | 2/3 | 48 | 31/50 | 100.66 |
| P11 | Warren Buffett | person | 0.517 | 3/3 | 48 | 30/50 | 85.12 |
| P12 | Tim Cook | person | 0.47 | 1/2 | 35 | 30/50 | 92.8 |
| P13 | Sundar Pichai | person | 0.533 | 1/2 | 35 | 31/50 | 84.89 |
| P14 | Satya Nadella | person | 0.496 | 1/2 | 26 | 32/50 | 109.0 |
| P15 | Sam Altman | person | 0.511 | 1/2 | 29 | 30/50 | 105.95 |
| Q01 | OFAC SDN List Russia sanctions | query | 0.517 | 1/1 | 8 | 12/16 | 55.94 |
| Q02 | cryptocurrency money launderin | query | 0.5 | 0/1 | 9 | 12/16 | 54.09 |
| Q03 | Pegasus spyware NSO Group | query | 0.5 | 1/1 | 20 | 12/16 | 52.34 |

## Interpretation

- **Q** reflects evidence corroboration: most claims come from a single source → UNRESOLVED → Q~0.5. Q=1.0 requires ≥2 independent sources per claim.
- **Auto keyword hit rate** checks whether known ground-truth keywords appear in the report.
- **Tool success rate** reflects API availability, not system correctness.
- Baseline limitations: static tool selection, no adaptive re-querying, sentence-level claim extraction.