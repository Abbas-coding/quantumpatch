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
| openid-client | 110 | 6 | 104 | 5% | 5 | 100% | 6 | 6 | 100% | 83% | 83% |
| pygoat | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| web-push | 32 | 4 | 28 | 12% | 6 | 67% | 5 | 4 | 80% | 80% | 80% |
| **Total** | 669 | 63 | 606 | 9% | 67 | 93% | 64 | 63 | 98% | 97% | 81% |

¹ Hits not marked `likely_noise`. A hit is likely noise when it is in a comment, in a test file, or only a mention of an algorithm name; those are hidden by default but kept for the full inventory.

## With and without Tree-sitter

The same corpus scanned with the parsers turned off (`QP_PARSERS=off`): what the regex rules find alone. Tree-sitter adds imports, aliases, constants and library APIs, and marks strings that are only compared against, logged or used as a type.

| Scanner | Hits | Shown | Precision shown | Real uses | Found | Recall | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Regex only | 662 | 80 | 76% | 64 | 62 | 97% | 78% |
| With Tree-sitter | 669 | 67 | 93% | 64 | 63 | 98% | 81% |

## By algorithm

| Algorithm | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3DES | 3 | 0 | 3 | 0% | 1 | 0% | 0 | 0 | n/a | n/a | n/a |
| AES-128 | 21 | 3 | 18 | 14% | 4 | 75% | 4 | 3 | 75% | 75% | 75% |
| DSA | 2 | 0 | 2 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| ECDH | 38 | 5 | 33 | 13% | 6 | 83% | 5 | 5 | 100% | 100% | 100% |
| ECDSA | 51 | 5 | 46 | 10% | 6 | 83% | 5 | 5 | 100% | 100% | 100% |
| Ed25519 | 1 | 1 | 0 | 100% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| JWT-ES256 | 57 | 5 | 52 | 9% | 5 | 100% | 5 | 5 | 100% | 100% | 100% |
| JWT-RS256 | 39 | 10 | 29 | 26% | 11 | 91% | 10 | 10 | 100% | 100% | 60% |
| MD5 | 11 | 7 | 4 | 64% | 7 | 100% | 7 | 7 | 100% | 100% | 100% |
| RSA | 85 | 5 | 80 | 6% | 4 | 100% | 5 | 5 | 100% | 80% | 80% |
| RSA-Signature | 158 | 10 | 148 | 6% | 10 | 100% | 10 | 10 | 100% | 100% | 60% |
| SHA-1 | 192 | 8 | 184 | 4% | 8 | 100% | 8 | 8 | 100% | 100% | 75% |
| Weak-KDF | 1 | 1 | 0 | 100% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| Weak-PRNG | 10 | 3 | 7 | 30% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |

## By language

| Language | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| javascript | 141 | 23 | 118 | 16% | 25 | 92% | 24 | 23 | 96% | 96% | 79% |
| json | 6 | 0 | 6 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| pem | 38 | 4 | 34 | 11% | 4 | 100% | 4 | 4 | 100% | 100% | 100% |
| python | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| typescript | 315 | 30 | 285 | 10% | 32 | 91% | 30 | 30 | 100% | 97% | 77% |
| xml | 161 | 0 | 161 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |

## Corpus

| Repository | Commit | Files scanned | Scan time |
|---|---|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat) | `2aa4cc14f251` | 171 | 1.2 s |
| [nodegoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e` | 53 | 0.3 s |
| [dvna](https://github.com/appsecco/dvna) | `9ba473add536` | 15 | 0.1 s |
| [juice-shop](https://github.com/juice-shop/juice-shop) | `ab1f9935be5a` | 884 | 14.3 s |
| [dvws-node](https://github.com/snoopysecurity/dvws-node) | `4221c04f1329` | 84 | 1.0 s |
| [node-saml](https://github.com/node-saml/node-saml) | `3d083fb2e557` | 115 | 3.6 s |
| [node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | `b924272f2919` | 69 | 0.7 s |
| [openid-client](https://github.com/panva/openid-client) | `0aff2a7d24ea` | 147 | 1.8 s |
| [web-push](https://github.com/web-push-libs/web-push) | `5cecd530ab2a` | 25 | 0.4 s |
