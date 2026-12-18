# Scanner benchmark results

_Generated 2026-12-19 by `packages/engine/benchmarks/run.py`, engine 0.1.0, deterministic scanner only (no LLM)._

Precision = real hits / labelled hits. Recall = real uses found / real uses in the labels (including ones found by manual review). "Shown" columns count only hits that aren't marked likely noise, which is what users see by default. Recall@15 counts only the top 15 hits the AI analyst sees. What counts as real is defined in [README.md](README.md).

| Repository | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dvna | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| juice-shop | 22 | 5 | 17 | 23% | 6 | 83% | 7 | 5 | 71% | 71% | 71% |
| nodegoat | 1 | 1 | 0 | 100% | 1 | 100% | 2 | 1 | 50% | 50% | 50% |
| pygoat | 6 | 4 | 2 | 67% | 4 | 100% | 6 | 4 | 67% | 67% | 67% |
| **Total** | 32 | 13 | 19 | 41% | 14 | 93% | 18 | 13 | 72% | 72% | 72% |

¹ Hits not marked `likely_noise`. A hit is likely noise when it is in a comment, in a test file, or only a mention of an algorithm name; those are hidden by default but kept for the full inventory.

## By algorithm

| Algorithm | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ECDH | 4 | 0 | 4 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| ECDSA | 5 | 0 | 5 | 0% | 0 | n/a | 1 | 0 | 0% | 0% | 0% |
| JWT-RS256 | 2 | 1 | 1 | 50% | 2 | 50% | 1 | 1 | 100% | 100% | 100% |
| MD5 | 11 | 7 | 4 | 64% | 7 | 100% | 7 | 7 | 100% | 100% | 100% |
| RSA | 6 | 2 | 4 | 33% | 2 | 100% | 3 | 2 | 67% | 67% | 67% |
| RSA-Signature | 0 | 0 | 0 | n/a | 0 | n/a | 1 | 0 | 0% | 0% | 0% |
| SHA-1 | 2 | 1 | 1 | 50% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| Weak-KDF | 0 | 0 | 0 | n/a | 0 | n/a | 1 | 0 | 0% | 0% | 0% |
| Weak-PRNG | 2 | 2 | 0 | 100% | 2 | 100% | 3 | 2 | 67% | 67% | 67% |

## By language

| Language | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| javascript | 5 | 4 | 1 | 80% | 4 | 100% | 4 | 4 | 100% | 100% | 100% |
| not scanned | 0 | 0 | 0 | n/a | 0 | n/a | 1 | 0 | 0% | 0% | 0% |
| pem | 1 | 1 | 0 | 100% | 1 | 100% | 2 | 1 | 50% | 50% | 50% |
| python | 6 | 4 | 2 | 67% | 4 | 100% | 6 | 4 | 67% | 67% | 67% |
| typescript | 20 | 4 | 16 | 20% | 5 | 80% | 5 | 4 | 80% | 80% | 80% |

## Corpus

| Repository | Commit | Files scanned | Scan time |
|---|---|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat) | `2aa4cc14f251` | 171 | 0.9 s |
| [nodegoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e` | 53 | 0.2 s |
| [dvna](https://github.com/appsecco/dvna) | `9ba473add536` | 15 | 0.1 s |
| [juice-shop](https://github.com/juice-shop/juice-shop) | `ab1f9935be5a` | 881 | 9.9 s |
