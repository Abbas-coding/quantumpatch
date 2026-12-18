# Scanner benchmark results

_Generated 2026-12-19 by `packages/engine/benchmarks/run.py`, engine 0.1.0, deterministic scanner only (no LLM)._

Precision = real hits / labelled hits. Recall = real uses found / real uses in the labels (including ones found by manual review). Recall@15 counts only the top 15 hits the AI analyst sees. What counts as real is defined in [README.md](README.md).

| Repository | Hits | Real | Noise | Precision | Real uses | Found | Recall | Recall@15 | Noise flagged¹ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dvna | 3 | 3 | 0 | 100% | 3 | 3 | 100% | 100% | n/a |
| juice-shop | 23 | 5 | 18 | 22% | 7 | 5 | 71% | 71% | 89% |
| nodegoat | 2 | 1 | 1 | 50% | 2 | 1 | 50% | 50% | 0% |
| pygoat | 6 | 4 | 2 | 67% | 6 | 4 | 67% | 67% | 100% |
| **Total** | 34 | 13 | 21 | 38% | 18 | 13 | 72% | 72% | 86% |

¹ Share of noise hits the scanner already marks as likely noise (in a comment, in a test file, or a mention-only match), which helps the AI analyst dismiss them.

## By algorithm

| Algorithm | Hits | Real | Noise | Precision | Real uses | Found | Recall | Recall@15 | Noise flagged¹ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ECDH | 4 | 0 | 4 | 0% | 0 | 0 | n/a | n/a | 100% |
| ECDSA | 5 | 0 | 5 | 0% | 1 | 0 | 0% | 0% | 100% |
| JWT-RS256 | 2 | 1 | 1 | 50% | 1 | 1 | 100% | 100% | 0% |
| MD5 | 11 | 7 | 4 | 64% | 7 | 7 | 100% | 100% | 100% |
| RSA | 6 | 2 | 4 | 33% | 3 | 2 | 67% | 67% | 100% |
| RSA-Signature | 0 | 0 | 0 | n/a | 1 | 0 | 0% | 0% | n/a |
| SHA-1 | 3 | 1 | 2 | 33% | 1 | 1 | 100% | 100% | 50% |
| Weak-KDF | 1 | 0 | 1 | 0% | 1 | 0 | 0% | 0% | 0% |
| Weak-PRNG | 2 | 2 | 0 | 100% | 3 | 2 | 67% | 67% | n/a |

## By language

| Language | Hits | Real | Noise | Precision | Real uses | Found | Recall | Recall@15 | Noise flagged¹ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| javascript | 6 | 4 | 2 | 67% | 4 | 4 | 100% | 100% | 50% |
| not scanned | 0 | 0 | 0 | n/a | 1 | 0 | 0% | 0% | n/a |
| pem | 1 | 1 | 0 | 100% | 2 | 1 | 50% | 50% | n/a |
| python | 6 | 4 | 2 | 67% | 6 | 4 | 67% | 67% | 100% |
| typescript | 21 | 4 | 17 | 19% | 5 | 4 | 80% | 80% | 88% |

## Corpus

| Repository | Commit | Files scanned | Scan time |
|---|---|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat) | `2aa4cc14f251` | 171 | 1.0 s |
| [nodegoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e` | 53 | 0.3 s |
| [dvna](https://github.com/appsecco/dvna) | `9ba473add536` | 15 | 0.1 s |
| [juice-shop](https://github.com/juice-shop/juice-shop) | `ab1f9935be5a` | 881 | 9.8 s |
