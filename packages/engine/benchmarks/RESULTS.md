# Scanner benchmark results

_Generated 2026-12-19 by `packages/engine/benchmarks/run.py`, engine 0.1.0, deterministic scanner only (no LLM), Tree-sitter grammars: javascript, typescript, tsx._

Precision = real hits / labelled hits. Recall = real uses found / real uses in the labels (including ones found by manual review). "Shown" columns count only hits that aren't marked likely noise, which is what users see by default. Recall@15 counts only the top 15 hits the AI analyst sees. What counts as real is defined in [README.md](README.md).

| Repository | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dvna | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| dvws-node | 10 | 1 | 9 | 10% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| juice-shop | 28 | 9 | 19 | 32% | 10 | 90% | 9 | 9 | 100% | 100% | 100% |
| node-jsonwebtoken | 101 | 14 | 87 | 14% | 14 | 100% | 14 | 14 | 100% | 100% | 71% |
| node-saml | 374 | 17 | 357 | 5% | 19 | 89% | 17 | 17 | 100% | 100% | 65% |
| nodegoat | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| openid-client | 110 | 6 | 104 | 5% | 28 | 18% | 6 | 6 | 100% | 83% | 67% |
| pygoat | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| **Total** | 637 | 59 | 578 | 9% | 84 | 69% | 59 | 59 | 100% | 98% | 80% |

¹ Hits not marked `likely_noise`. A hit is likely noise when it is in a comment, in a test file, or only a mention of an algorithm name; those are hidden by default but kept for the full inventory.

## With and without Tree-sitter

The same corpus scanned with the parsers turned off (`QP_PARSERS=off`): what the regex rules find alone. Tree-sitter adds imports, aliases, constants and library APIs, and marks strings that are only compared against, logged or used as a type.

| Scanner | Hits | Shown | Precision shown | Real uses | Found | Recall | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Regex only | 630 | 98 | 58% | 59 | 58 | 98% | 78% |
| With Tree-sitter | 637 | 84 | 69% | 59 | 59 | 100% | 80% |

## By algorithm

| Algorithm | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3DES | 3 | 0 | 3 | 0% | 1 | 0% | 0 | 0 | n/a | n/a | n/a |
| AES-128 | 8 | 2 | 6 | 25% | 3 | 67% | 2 | 2 | 100% | 100% | 100% |
| DSA | 2 | 0 | 2 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| ECDH | 33 | 4 | 29 | 12% | 12 | 33% | 4 | 4 | 100% | 100% | 100% |
| ECDSA | 42 | 4 | 38 | 10% | 6 | 67% | 4 | 4 | 100% | 100% | 100% |
| Ed25519 | 1 | 1 | 0 | 100% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| JWT-ES256 | 54 | 4 | 50 | 7% | 15 | 27% | 4 | 4 | 100% | 100% | 75% |
| JWT-RS256 | 39 | 10 | 29 | 26% | 12 | 83% | 10 | 10 | 100% | 100% | 60% |
| MD5 | 11 | 7 | 4 | 64% | 7 | 100% | 7 | 7 | 100% | 100% | 100% |
| RSA | 84 | 5 | 79 | 6% | 4 | 100% | 5 | 5 | 100% | 80% | 80% |
| RSA-Signature | 157 | 10 | 147 | 6% | 10 | 100% | 10 | 10 | 100% | 100% | 60% |
| SHA-1 | 192 | 8 | 184 | 4% | 8 | 100% | 8 | 8 | 100% | 100% | 75% |
| Weak-KDF | 1 | 1 | 0 | 100% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| Weak-PRNG | 10 | 3 | 7 | 30% | 4 | 75% | 3 | 3 | 100% | 100% | 100% |

## By language

| Language | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| javascript | 114 | 19 | 95 | 17% | 26 | 73% | 19 | 19 | 100% | 100% | 79% |
| json | 6 | 0 | 6 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| pem | 33 | 4 | 29 | 12% | 4 | 100% | 4 | 4 | 100% | 100% | 100% |
| python | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| typescript | 315 | 30 | 285 | 10% | 48 | 60% | 30 | 30 | 100% | 97% | 73% |
| xml | 161 | 0 | 161 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |

## Corpus

| Repository | Commit | Files scanned | Scan time |
|---|---|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat) | `2aa4cc14f251` | 171 | 1.2 s |
| [nodegoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e` | 53 | 0.3 s |
| [dvna](https://github.com/appsecco/dvna) | `9ba473add536` | 15 | 0.1 s |
| [juice-shop](https://github.com/juice-shop/juice-shop) | `ab1f9935be5a` | 884 | 14.3 s |
| [dvws-node](https://github.com/snoopysecurity/dvws-node) | `4221c04f1329` | 84 | 1.0 s |
| [node-saml](https://github.com/node-saml/node-saml) | `3d083fb2e557` | 115 | 3.4 s |
| [node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | `b924272f2919` | 69 | 0.7 s |
| [openid-client](https://github.com/panva/openid-client) | `0aff2a7d24ea` | 147 | 2.0 s |
