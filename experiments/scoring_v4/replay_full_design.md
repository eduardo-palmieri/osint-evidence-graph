# Replay of stored evidence under the full design

Cases: 30.  Bonferroni over 12 tests.

| Config | mean Q | mean nS | total nS | mean nC | merged | guard-blocked |
|---|---|---|---|---|---|---|
| spec_source_off | 0.5054 | 1.400 | 42 | 0.433 | 0 | 0 |
| spec_source_on | 0.5190 | 3.167 | 95 | 0.400 | 146 | 301 |
| spec_family_off | 0.4970 | 0.033 | 1 | 0.433 | 0 | 0 |
| spec_family_on | 0.5001 | 0.500 | 15 | 0.400 | 146 | 301 |
| legacy_source_off | 0.4974 | 1.400 | 42 | 1.567 | 0 | 0 |
| legacy_source_on | 0.5228 | 4.433 | 133 | 1.200 | 316 | 0 |
| legacy_family_off | 0.4890 | 0.033 | 1 | 1.567 | 0 | 0 |
| legacy_family_on | 0.4953 | 0.767 | 23 | 1.200 | 316 | 0 |

| Test (on Q) | mean diff | 95% CI | W | p | p Bonf. | d_z |
|---|---|---|---|---|---|---|
| spec: normalisation effect, source counting | +0.0136 | [+0.0089, +0.0190] | 0.0 | 2.68e-05 | 3.21e-04 | 0.95 |
| spec: normalisation effect, family counting | +0.0031 | [+0.0016, +0.0049] | 3.0 | 1.10e-03 | 1.32e-02 | 0.651 |
| spec: counting effect, normalisation off | -0.0084 | [-0.0125, -0.0050] | 0.0 | 5.67e-05 | 6.81e-04 | -0.776 |
| spec: counting effect, normalisation on | -0.0189 | [-0.0256, -0.0128] | 0.0 | 1.82e-05 | 2.18e-04 | -1.042 |
| spec: counting x normalisation interaction | -0.0106 | [-0.0156, -0.0063] | 4.5 | 1.12e-04 | 1.35e-03 | -0.816 |
| legacy: normalisation effect, source counting | +0.0254 | [+0.0173, +0.0339] | 0.0 | 8.27e-06 | 9.92e-05 | 1.071 |
| legacy: normalisation effect, family counting | +0.0064 | [+0.0029, +0.0102] | 12.0 | 2.25e-03 | 2.70e-02 | 0.604 |
| legacy: counting effect, normalisation off | -0.0084 | [-0.0125, -0.0050] | 0.0 | 5.76e-05 | 6.91e-04 | -0.78 |
| legacy: counting effect, normalisation on | -0.0274 | [-0.0361, -0.0195] | 0.0 | 1.22e-05 | 1.47e-04 | -1.154 |
| legacy: counting x normalisation interaction | -0.0190 | [-0.0251, -0.0133] | 0.0 | 1.82e-05 | 2.18e-04 | -1.126 |
| design effect: spec vs legacy (source, off) | +0.0080 | [+0.0022, +0.0149] | 0.0 | 2.77e-02 | 3.32e-01 | 0.439 |
| design effect: spec vs legacy (family, on) | +0.0047 | [-0.0007, +0.0115] | 58.0 | 6.05e-01 | 1.00e+00 | 0.271 |