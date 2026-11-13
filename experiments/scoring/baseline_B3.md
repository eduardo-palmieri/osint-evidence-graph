# B3 Baseline Metrics — v1.0

**Date:** 2026-11-13  
**Cases:** 30  
**Mode:** grounded  

## Aggregate

| Metric | Value |
|---|---|
| Mean Q (evidence sufficiency) | **0.506** |
| Auto keyword hit rate | **80.0%** (52/65) |
| Tool success rate | **68.1%** |
| Mean investigation duration | **86.1s** |
| Supported claim rate | **2.2%** (64/2960) |
| Unresolved claim rate | **97.2%** |
| Contradiction rate | **0.6%** |

## Per-Case Results

| ID | Target | Type | Q | Auto | Hits | Tools OK/All | Time(s) |
|---|---|---|---|---|---|---|---|
| C01 | CVE-2021-44228 Log4Shell Apach | query | 0.509 | 2/3 | 12 | 11/16 | 60.66 |
| C02 | CVE-2023-44487 HTTP/2 Rapid Re | query | 0.5 | 1/1 | 6 | 11/16 | 50.52 |
| D01 | wikipedia.org | domain | 0.5 | 1/1 | 21 | 18/27 | 127.78 |
| D02 | kremlin.ru | domain | 0.5 | 1/1 | 26 | 19/27 | 127.5 |
| D03 | bbc.co.uk | domain | 0.522 | 1/1 | 29 | 18/27 | 127.75 |
| I01 | 8.8.8.8 | ip | 0.506 | 3/3 | 16 | 13/17 | 126.31 |
| I02 | 1.1.1.1 | ip | 0.507 | 1/1 | 15 | 13/17 | 125.09 |
| O01 | Amnesty International | org | 0.524 | 1/2 | 29 | 15/20 | 28.42 |
| O02 | Tesla Inc | org | 0.52 | 3/3 | 31 | 17/20 | 36.97 |
| O03 | Wagner Group | org | 0.505 | 3/3 | 33 | 17/20 | 55.94 |
| O04 | Interpol | org | 0.507 | 0/2 | 36 | 15/20 | 50.45 |
| O05 | Binance | org | 0.505 | 2/2 | 48 | 17/20 | 36.48 |
| P01 | Elon Musk | person | 0.504 | 3/3 | 40 | 27/41 | 110.7 |
| P02 | Angela Merkel | person | 0.488 | 3/3 | 41 | 27/41 | 86.58 |
| P03 | Jeff Bezos | person | 0.504 | 2/2 | 35 | 27/41 | 91.02 |
| P04 | Volodymyr Zelensky | person | 0.515 | 3/3 | 35 | 26/41 | 143.86 |
| P05 | Bill Gates | person | 0.513 | 3/3 | 25 | 21/41 | 126.83 |
| P06 | Xi Jinping | person | 0.501 | 3/3 | 42 | 27/41 | 122.0 |
| P07 | Mark Zuckerberg | person | 0.511 | 2/2 | 32 | 27/41 | 95.83 |
| P08 | Ursula von der Leyen | person | 0.516 | 2/3 | 49 | 28/41 | 87.5 |
| P09 | Jair Bolsonaro | person | 0.493 | 3/3 | 44 | 27/41 | 88.53 |
| P10 | Narendra Modi | person | 0.504 | 3/3 | 47 | 27/41 | 95.11 |
| P11 | Warren Buffett | person | 0.522 | 0/3 | 48 | 28/41 | 83.86 |
| P12 | Tim Cook | person | 0.48 | 1/2 | 44 | 28/41 | 91.95 |
| P13 | Sundar Pichai | person | 0.518 | 0/2 | 29 | 27/41 | 89.0 |
| P14 | Satya Nadella | person | 0.5 | 1/2 | 30 | 28/41 | 87.23 |
| P15 | Sam Altman | person | 0.505 | 1/2 | 31 | 27/41 | 86.88 |
| Q01 | OFAC SDN List Russia sanctions | query | 0.5 | 1/1 | 3 | 9/16 | 54.64 |
| Q02 | cryptocurrency money launderin | query | 0.5 | 1/1 | 11 | 13/16 | 36.73 |
| Q03 | Pegasus spyware NSO Group | query | 0.507 | 1/1 | 19 | 12/16 | 49.41 |

## Interpretation

- **Q** reflects evidence corroboration: most claims come from a single source → UNRESOLVED → Q~0.5. Q=1.0 requires ≥2 independent sources per claim.
- **Auto keyword hit rate** checks whether known ground-truth keywords appear in the report.
- **Tool success rate** reflects API availability, not system correctness.
- Baseline limitations: static tool selection, no adaptive re-querying, sentence-level claim extraction.