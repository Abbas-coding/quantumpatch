# Scanner benchmark results

_Generated 2026-12-19 by `packages/engine/benchmarks/run.py`, engine 0.1.0, deterministic scanner only (no LLM), Tree-sitter grammars: javascript, typescript, tsx, java, kotlin, go, csharp._

Precision = real hits / labelled hits. Recall = real uses found / real uses in the labels (including ones found by manual review). "Shown" columns count only hits that aren't marked likely noise, which is what users see by default. Recall@15 counts only the top 15 hits the AI analyst sees. What counts as real is defined in [README.md](README.md).

| Repository | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| auth0-android | 180 | 15 | 165 | 8% | 19 | 79% | 15 | 15 | 100% | 100% | 87% |
| auth0-dotnet | 374 | 0 | 374 | 0% | 281 | 0% | 1 | 0 | 0% | 0% | 0% |
| certmagic | 32 | 10 | 22 | 31% | 10 | 100% | 10 | 10 | 100% | 100% | 100% |
| dvna | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| dvws-node | 10 | 1 | 9 | 10% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| go-webauthn | 409 | 38 | 371 | 9% | 80 | 48% | 38 | 38 | 100% | 100% | 26% |
| golang-jwt | 160 | 20 | 140 | 12% | 20 | 100% | 20 | 20 | 100% | 100% | 75% |
| govwa | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| java-jwt | 517 | 15 | 502 | 3% | 15 | 100% | 15 | 15 | 100% | 100% | 87% |
| juice-shop | 28 | 9 | 19 | 32% | 10 | 90% | 9 | 9 | 100% | 100% | 100% |
| jwt-dotnet | 205 | 18 | 187 | 9% | 19 | 95% | 22 | 18 | 82% | 82% | 36% |
| kjwt | 40 | 18 | 22 | 45% | 22 | 82% | 19 | 18 | 95% | 95% | 74% |
| node-jsonwebtoken | 101 | 14 | 87 | 14% | 14 | 100% | 14 | 14 | 100% | 100% | 71% |
| node-saml | 374 | 17 | 357 | 5% | 19 | 89% | 17 | 17 | 100% | 100% | 65% |
| nodegoat | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| openid-client | 110 | 6 | 104 | 5% | 5 | 100% | 6 | 6 | 100% | 83% | 83% |
| pygoat | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| web-push | 32 | 4 | 28 | 12% | 6 | 67% | 5 | 4 | 80% | 80% | 80% |
| webgoat | 99 | 29 | 70 | 29% | 41 | 71% | 29 | 29 | 100% | 100% | 41% |
| webgoat-net | 4 | 3 | 1 | 75% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| **Total** | 2692 | 232 | 2460 | 9% | 580 | 40% | 239 | 232 | 97% | 97% | 64% |

¹ Hits not marked `likely_noise`. A hit is likely noise when it is in a comment, in a test file, or only a mention of an algorithm name; those are hidden by default but kept for the full inventory.

## With and without Tree-sitter

The same corpus scanned with the parsers turned off (`QP_PARSERS=off`): what the regex rules find alone. Tree-sitter adds imports, aliases, constants and library APIs, and marks strings that are only compared against, logged or used as a type.

| Scanner | Hits | Shown | Precision shown | Real uses | Found | Recall | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Regex only | 2237 | 584 | 29% | 239 | 174 | 73% | 50% |
| With Tree-sitter | 2692 | 580 | 40% | 239 | 232 | 97% | 64% |

## By algorithm

| Algorithm | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3DES | 3 | 0 | 3 | 0% | 1 | 0% | 0 | 0 | n/a | n/a | n/a |
| AES-128 | 21 | 3 | 18 | 14% | 4 | 75% | 4 | 3 | 75% | 75% | 75% |
| AES-ECB | 4 | 0 | 4 | 0% | 1 | 0% | 0 | 0 | n/a | n/a | n/a |
| DSA | 2 | 0 | 2 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| ECDH | 52 | 6 | 46 | 12% | 7 | 86% | 6 | 6 | 100% | 100% | 100% |
| ECDSA | 578 | 46 | 532 | 8% | 83 | 55% | 48 | 46 | 96% | 96% | 56% |
| Ed25519 | 24 | 7 | 17 | 29% | 7 | 100% | 7 | 7 | 100% | 100% | 29% |
| JWT-ES256 | 444 | 24 | 420 | 5% | 129 | 19% | 25 | 24 | 96% | 96% | 76% |
| JWT-RS256 | 510 | 40 | 470 | 8% | 210 | 19% | 41 | 40 | 98% | 98% | 59% |
| MD5 | 66 | 12 | 54 | 18% | 20 | 60% | 12 | 12 | 100% | 100% | 100% |
| RSA | 442 | 23 | 419 | 5% | 22 | 100% | 23 | 23 | 100% | 96% | 96% |
| RSA-Signature | 252 | 37 | 215 | 15% | 45 | 82% | 39 | 37 | 95% | 95% | 59% |
| SHA-1 | 267 | 15 | 252 | 6% | 31 | 48% | 15 | 15 | 100% | 100% | 60% |
| TLS-1.2 | 1 | 1 | 0 | 100% | 1 | 100% | 1 | 1 | 100% | 100% | 0% |
| Weak-KDF | 4 | 4 | 0 | 100% | 4 | 100% | 4 | 4 | 100% | 100% | 75% |
| Weak-PRNG | 22 | 14 | 8 | 64% | 15 | 93% | 14 | 14 | 100% | 100% | 21% |

## By language

| Language | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| csharp | 583 | 21 | 562 | 4% | 303 | 7% | 26 | 21 | 81% | 81% | 42% |
| go | 593 | 71 | 522 | 12% | 113 | 63% | 71 | 71 | 100% | 100% | 54% |
| java | 743 | 53 | 690 | 7% | 68 | 78% | 53 | 53 | 100% | 100% | 62% |
| javascript | 141 | 23 | 118 | 16% | 25 | 92% | 24 | 23 | 96% | 96% | 79% |
| json | 8 | 1 | 7 | 12% | 1 | 100% | 1 | 1 | 100% | 100% | 0% |
| kotlin | 74 | 23 | 51 | 31% | 28 | 82% | 24 | 23 | 96% | 96% | 79% |
| pem | 66 | 4 | 62 | 6% | 4 | 100% | 4 | 4 | 100% | 100% | 100% |
| python | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| typescript | 315 | 30 | 285 | 10% | 32 | 91% | 30 | 30 | 100% | 97% | 77% |
| xml | 161 | 0 | 161 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |

## Corpus

| Repository | Commit | Files scanned | Scan time |
|---|---|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat) | `2aa4cc14f251` | 171 | 0.4 s |
| [nodegoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e` | 53 | 0.1 s |
| [dvna](https://github.com/appsecco/dvna) | `9ba473add536` | 15 | 0.0 s |
| [juice-shop](https://github.com/juice-shop/juice-shop) | `ab1f9935be5a` | 884 | 5.3 s |
| [dvws-node](https://github.com/snoopysecurity/dvws-node) | `4221c04f1329` | 84 | 0.3 s |
| [node-saml](https://github.com/node-saml/node-saml) | `3d083fb2e557` | 115 | 1.2 s |
| [node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | `b924272f2919` | 69 | 0.2 s |
| [openid-client](https://github.com/panva/openid-client) | `0aff2a7d24ea` | 147 | 0.7 s |
| [web-push](https://github.com/web-push-libs/web-push) | `5cecd530ab2a` | 25 | 0.2 s |
| [java-jwt](https://github.com/auth0/java-jwt) | `46c4416d03dc` | 97 | 0.9 s |
| [kjwt](https://github.com/nefilim/kjwt) | `4fca24e47bcf` | 19 | 0.2 s |
| [webgoat](https://github.com/WebGoat/WebGoat) | `c69994f6c973` | 963 | 4.5 s |
| [auth0-android](https://github.com/auth0/Auth0.Android) | `bee9a8a8ff3a` | 275 | 3.3 s |
| [govwa](https://github.com/0c34/govwa) | `4058f79f31ee` | 26 | 0.3 s |
| [golang-jwt](https://github.com/golang-jwt/jwt) | `fbcecfe98dc2` | 61 | 0.3 s |
| [go-webauthn](https://github.com/go-webauthn/webauthn) | `e1c5719e0530` | 177 | 3.0 s |
| [certmagic](https://github.com/caddyserver/certmagic) | `39d4023d8819` | 48 | 0.7 s |
| [webgoat-net](https://github.com/jerryhoff/WebGoat.NET) | `1c6cab19f902` | 167 | 0.6 s |
| [jwt-dotnet](https://github.com/jwt-dotnet/jwt) | `4f939f68f991` | 124 | 0.7 s |
| [auth0-dotnet](https://github.com/auth0/auth0.net) | `e9321067f345` | 5001 | 24.2 s |
