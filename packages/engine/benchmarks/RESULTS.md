# Scanner benchmark results

_Generated 2026-12-19 by `packages/engine/benchmarks/run.py`, engine 0.1.0, deterministic scanner only (no LLM)._

Precision = real hits / labelled hits. Recall = real uses found / real uses in the labels (including ones found by manual review). "Shown" columns count only hits that aren't marked likely noise, which is what users see by default. Recall@15 counts only the top 15 hits the AI analyst sees. What counts as real is defined in [README.md](README.md).

| Repository | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dvna | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| juice-shop | 26 | 9 | 17 | 35% | 10 | 90% | 9 | 9 | 100% | 100% | 100% |
| nodegoat | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| pygoat | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| **Total** | 40 | 21 | 19 | 52% | 22 | 95% | 21 | 21 | 100% | 100% | 100% |

¹ Hits not marked `likely_noise`. A hit is likely noise when it is in a comment, in a test file, or only a mention of an algorithm name; those are hidden by default but kept for the full inventory.

## By algorithm

| Algorithm | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ECDH | 4 | 0 | 4 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| ECDSA | 6 | 1 | 5 | 17% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| Ed25519 | 1 | 1 | 0 | 100% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| JWT-RS256 | 2 | 1 | 1 | 50% | 2 | 50% | 1 | 1 | 100% | 100% | 100% |
| MD5 | 11 | 7 | 4 | 64% | 7 | 100% | 7 | 7 | 100% | 100% | 100% |
| RSA | 7 | 3 | 4 | 43% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| RSA-Signature | 2 | 2 | 0 | 100% | 2 | 100% | 2 | 2 | 100% | 100% | 100% |
| SHA-1 | 3 | 2 | 1 | 67% | 2 | 100% | 2 | 2 | 100% | 100% | 100% |
| Weak-KDF | 1 | 1 | 0 | 100% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| Weak-PRNG | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |

## By language

| Language | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| javascript | 5 | 4 | 1 | 80% | 4 | 100% | 4 | 4 | 100% | 100% | 100% |
| pem | 4 | 4 | 0 | 100% | 4 | 100% | 4 | 4 | 100% | 100% | 100% |
| python | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| typescript | 23 | 7 | 16 | 30% | 8 | 88% | 7 | 7 | 100% | 100% | 100% |

## Corpus

| Repository | Commit | Files scanned | Scan time |
|---|---|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat) | `2aa4cc14f251` | 171 | 1.0 s |
| [nodegoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e` | 53 | 0.3 s |
| [dvna](https://github.com/appsecco/dvna) | `9ba473add536` | 15 | 0.1 s |
| [juice-shop](https://github.com/juice-shop/juice-shop) | `ab1f9935be5a` | 882 | 11.6 s |
