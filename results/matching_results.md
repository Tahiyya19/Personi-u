# Matching results (G2)

- backend: facenet-vggface2
- date: 2026-12-14   target FAR: 1%
- calibration identities: 15, test identities: 15 (different people)
- fixed threshold (from clean calibration probes): 0.367
- per-level thresholds: L0=0.373, L1=0.369, L2=0.364, L3=0.333

## By estimated quality level (test identities)

| Level | genuine probes | impostor pairs | fixed thr | fixed TAR | fixed FAR | adaptive thr | adaptive TAR | adaptive FAR |
|---|---|---|---|---|---|---|---|---|
| 0 | 151 | 2114 | 0.367 | 83.4% | 2.18% | 0.373 | 83.4% | 2.03% |
| 1 | 127 | 1778 | 0.367 | 88.2% | 2.25% | 0.369 | 88.2% | 2.25% |
| 2 | 131 | 1834 | 0.367 | 87.8% | 1.96% | 0.364 | 87.8% | 2.07% |
| 3 | 131 | 1834 | 0.367 | 94.7% | 1.85% | 0.333 | 94.7% | 3.60% |
| all | 540 | 7560 | 0.367 | 88.3% | 2.06% | per level | 88.3% | 2.47% |

TAR = share of genuine probes accepted (missed faces count as rejected). FAR = share of impostor pairs accepted.
A fair reading compares TAR where the FAR is similar; the fixed threshold's FAR drifts as images degrade.

## By true degradation type (adaptive uses the ESTIMATED level, not the true one)

| Degradation | genuine probes | face not found | fixed TAR | fixed FAR | adaptive TAR | adaptive FAR |
|---|---|---|---|---|---|---|
| clean | 60 | 0 | 88.3% | 1.79% | 88.3% | 1.79% |
| jpeg60 | 60 | 0 | 88.3% | 2.02% | 88.3% | 1.90% |
| jpeg30 | 60 | 0 | 88.3% | 2.26% | 88.3% | 2.02% |
| resize50 | 60 | 0 | 88.3% | 2.50% | 88.3% | 2.50% |
| resize25 | 60 | 0 | 86.7% | 1.90% | 86.7% | 2.14% |
| blur | 60 | 0 | 86.7% | 1.90% | 86.7% | 2.50% |
| lowlight | 60 | 0 | 91.7% | 1.67% | 91.7% | 3.10% |
| screenshot | 60 | 0 | 88.3% | 2.38% | 88.3% | 2.86% |
| chain | 60 | 0 | 88.3% | 2.14% | 88.3% | 3.45% |

Limits: small data set, one split, thresholds from limited impostor pairs. Report the numbers as they are.