# Impersonation scoring results (G3)

- cases: 75 synthetic cases from 15 test people (30 should be flagged)
- flag rule: score >= 0.5 for every method; weights face 0.60, name 0.25, handle 0.15

| Method | precision | recall | F1 | R-precision (top-K, K=#positives) | authorized reuse wrongly flagged |
|---|---|---|---|---|---|
| name-only, plain edit distance | 34.1% | 50.0% | 0.41 | 43.3% | 14 of 15 |
| name-only, normalised name | 33.3% | 50.0% | 0.40 | 50.0% | 15 of 15 |
| ours without registry | 58.7% | 90.0% | 0.71 | 56.7% | 13 of 15 |
| ours (face + name + handle + registry) | 81.8% | 90.0% | 0.86 | 90.0% | 0 of 15 |

The cases are generated from the same face model, so this checks the scoring logic. It is not a measure of accuracy on real fake profiles.