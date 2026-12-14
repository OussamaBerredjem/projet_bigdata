# Quality report - IoT-23

generated: 2026-12-09T17:46:35+00:00

| scenario | rows in | rows out | dropped | benign | malicious | imbalance |
|---|---:|---:|---:|---:|---:|---:|
| CTU-Honeypot-Capture-4-1 | 452 | 452 | 0 | 452 | 0 | None |
| CTU-Honeypot-Capture-5-1 | 1,374 | 1,374 | 0 | 1,374 | 0 | None |
| CTU-IoT-Malware-Capture-1-1 | 1,008,748 | 1,008,748 | 0 | 469,275 | 539,473 | 1.15 |
| CTU-IoT-Malware-Capture-17-1 | 54,659,855 | 54,659,855 | 0 | 31,438 | 54,628,417 | 1737.66 |
| CTU-IoT-Malware-Capture-20-1 | 3,209 | 3,209 | 0 | 3,193 | 16 | 199.56 |
| CTU-IoT-Malware-Capture-21-1 | 3,286 | 3,286 | 0 | 3,272 | 14 | 233.71 |
| CTU-IoT-Malware-Capture-3-1 | 156,103 | 156,103 | 0 | 4,536 | 151,567 | 33.41 |
| CTU-IoT-Malware-Capture-33-1 | 54,454,591 | 54,454,591 | 0 | 1,380,791 | 53,073,800 | 38.44 |
| CTU-IoT-Malware-Capture-34-1 | 23,145 | 23,145 | 0 | 1,923 | 21,222 | 11.04 |
| CTU-IoT-Malware-Capture-35-1 | 10,447,787 | 10,447,787 | 0 | 8,262,389 | 2,185,398 | 3.78 |
| CTU-IoT-Malware-Capture-36-1 | 13,645,098 | 13,645,098 | 0 | 2,663 | 13,642,435 | 5122.96 |
| CTU-IoT-Malware-Capture-39-1 | 73,568,981 | 73,568,981 | 0 | 7,337 | 73,561,644 | 10026.12 |
| CTU-IoT-Malware-Capture-42-1 | 4,426 | 4,426 | 0 | 4,420 | 6 | 736.67 |
| CTU-IoT-Malware-Capture-43-1 | 67,321,809 | 67,321,809 | 0 | 20,574,934 | 46,746,875 | 2.27 |
| CTU-IoT-Malware-Capture-44-1 | 237 | 237 | 0 | 211 | 26 | 8.12 |
| CTU-IoT-Malware-Capture-48-1 | 3,394,338 | 3,394,338 | 0 | 3,734 | 3,390,604 | 908.04 |
| CTU-IoT-Malware-Capture-49-1 | 5,410,561 | 5,410,561 | 0 | 3,665 | 5,406,896 | 1475.28 |
| CTU-IoT-Malware-Capture-52-1 | 19,781,378 | 19,781,378 | 0 | 1,794 | 19,779,584 | 11025.41 |
| CTU-IoT-Malware-Capture-60-1 | 3,581,028 | 3,581,028 | 0 | 2,476 | 3,578,552 | 1445.3 |
| CTU-IoT-Malware-Capture-7-1 | 11,454,714 | 11,454,714 | 0 | 75,955 | 11,378,759 | 149.81 |
| CTU-IoT-Malware-Capture-8-1 | 10,403 | 10,403 | 0 | 2,181 | 8,222 | 3.77 |
| CTU-IoT-Malware-Capture-9-1 | 6,378,293 | 6,378,293 | 0 | 22,548 | 6,355,745 | 281.88 |
| Somfy-01 | 130 | 130 | 0 | 130 | 0 | None |
| **TOTAL** | 325,309,946 | 325,309,946 | 0 | 30,860,691 | 294,449,255 | |

## Dropped rows by reason

- CTU-Honeypot-Capture-4-1: nothing dropped
- CTU-Honeypot-Capture-5-1: nothing dropped
- CTU-IoT-Malware-Capture-1-1: nothing dropped
- CTU-IoT-Malware-Capture-17-1: nothing dropped
- CTU-IoT-Malware-Capture-20-1: nothing dropped
- CTU-IoT-Malware-Capture-21-1: nothing dropped
- CTU-IoT-Malware-Capture-3-1: nothing dropped
- CTU-IoT-Malware-Capture-33-1: nothing dropped
- CTU-IoT-Malware-Capture-34-1: nothing dropped
- CTU-IoT-Malware-Capture-35-1: nothing dropped
- CTU-IoT-Malware-Capture-36-1: nothing dropped
- CTU-IoT-Malware-Capture-39-1: nothing dropped
- CTU-IoT-Malware-Capture-42-1: nothing dropped
- CTU-IoT-Malware-Capture-43-1: nothing dropped
- CTU-IoT-Malware-Capture-44-1: nothing dropped
- CTU-IoT-Malware-Capture-48-1: nothing dropped
- CTU-IoT-Malware-Capture-49-1: nothing dropped
- CTU-IoT-Malware-Capture-52-1: nothing dropped
- CTU-IoT-Malware-Capture-60-1: nothing dropped
- CTU-IoT-Malware-Capture-7-1: nothing dropped
- CTU-IoT-Malware-Capture-8-1: nothing dropped
- CTU-IoT-Malware-Capture-9-1: nothing dropped
- Somfy-01: nothing dropped

## Warnings

- CTU-Honeypot-Capture-4-1: only one class in this scenario (no benign or no malicious)
- CTU-Honeypot-Capture-5-1: only one class in this scenario (no benign or no malicious)
- CTU-IoT-Malware-Capture-17-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-20-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-21-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-3-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-33-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-34-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-36-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-39-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-42-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-48-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-49-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-52-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-60-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-7-1: strong class imbalance (ratio > 10)
- CTU-IoT-Malware-Capture-9-1: strong class imbalance (ratio > 10)
- Somfy-01: only one class in this scenario (no benign or no malicious)
