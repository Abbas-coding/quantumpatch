# Scanner benchmark results

_Generated 2027-01-02 by `packages/engine/benchmarks/run.py`, engine 0.1.0, deterministic scanner only (no LLM), Tree-sitter grammars: javascript, typescript, tsx, java, kotlin, go, csharp, c, cpp, rust._

Precision = real hits / labelled hits. Recall = real uses found / real uses in the labels (including ones found by manual review). "Shown" columns count only hits that aren't marked likely noise, which is what users see by default. Recall@15 counts only the top 15 hits the AI analyst sees. What counts as real is defined in [README.md](README.md).

| Repository | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| auth0-android | 180 | 15 | 165 | 8% | 19 | 79% | 15 | 15 | 100% | 100% | 87% |
| auth0-dotnet | 374 | 0 | 374 | 0% | 0 | n/a | 1 | 0 | 0% | 0% | 0% |
| certmagic | 32 | 10 | 22 | 31% | 10 | 100% | 10 | 10 | 100% | 100% | 100% |
| dvna | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| dvwa | 38 | 36 | 2 | 95% | 35 | 100% | 36 | 36 | 100% | 97% | 42% |
| dvws-node | 10 | 1 | 9 | 10% | 1 | 100% | 1 | 1 | 100% | 100% | 100% |
| go-webauthn | 409 | 38 | 371 | 9% | 80 | 48% | 38 | 38 | 100% | 100% | 26% |
| golang-jwt | 199 | 26 | 173 | 13% | 26 | 100% | 26 | 26 | 100% | 100% | 58% |
| govwa | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| java-jwt | 517 | 15 | 502 | 3% | 15 | 100% | 15 | 15 | 100% | 100% | 87% |
| jsonwebtoken | 274 | 43 | 231 | 16% | 43 | 100% | 43 | 43 | 100% | 100% | 35% |
| juice-shop | 30 | 11 | 19 | 37% | 12 | 92% | 11 | 11 | 100% | 100% | 100% |
| jwt-cpp | 267 | 19 | 248 | 7% | 32 | 59% | 21 | 19 | 90% | 90% | 62% |
| jwt-dotnet | 205 | 18 | 187 | 9% | 19 | 95% | 22 | 18 | 82% | 82% | 36% |
| kjwt | 40 | 18 | 22 | 45% | 22 | 82% | 19 | 18 | 95% | 95% | 74% |
| node-jsonwebtoken | 101 | 14 | 87 | 14% | 14 | 100% | 14 | 14 | 100% | 100% | 71% |
| node-saml | 374 | 17 | 357 | 5% | 19 | 89% | 17 | 17 | 100% | 100% | 65% |
| nodegoat | 3 | 3 | 0 | 100% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| openid-client | 110 | 6 | 104 | 5% | 5 | 100% | 6 | 6 | 100% | 83% | 83% |
| paho-mqtt-c | 87 | 6 | 81 | 7% | 11 | 55% | 7 | 6 | 86% | 86% | 71% |
| pygoat | 8 | 6 | 2 | 75% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| rage | 52 | 14 | 38 | 27% | 18 | 78% | 14 | 14 | 100% | 100% | 57% |
| railsgoat | 9 | 5 | 4 | 56% | 5 | 100% | 5 | 5 | 100% | 100% | 100% |
| vaultwarden | 26 | 9 | 17 | 35% | 11 | 82% | 9 | 9 | 100% | 100% | 100% |
| web-push | 32 | 4 | 28 | 12% | 6 | 67% | 5 | 4 | 80% | 80% | 80% |
| webgoat | 99 | 29 | 70 | 29% | 41 | 71% | 29 | 29 | 100% | 100% | 41% |
| webgoat-net | 4 | 3 | 1 | 75% | 3 | 100% | 3 | 3 | 100% | 100% | 100% |
| **Total** | 3486 | 372 | 3114 | 11% | 462 | 80% | 382 | 372 | 97% | 97% | 59% |

¹ Hits not marked `likely_noise`. A hit is likely noise when it is in a comment, in a test file, or only a mention of an algorithm name; those are hidden by default but kept for the full inventory.

## With and without Tree-sitter

The same corpus scanned with the parsers turned off (`QP_PARSERS=off`): what the regex rules find alone. Tree-sitter adds imports, aliases, constants and library APIs, and marks strings that are only compared against, logged or used as a type.

| Scanner | Hits | Shown | Precision shown | Real uses | Found | Recall | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Regex only | 3003 | 647 | 43% | 382 | 283 | 74% | 43% |
| With Tree-sitter | 3486 | 462 | 80% | 382 | 372 | 97% | 59% |

## By algorithm

| Algorithm | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3DES | 3 | 0 | 3 | 0% | 1 | 0% | 0 | 0 | n/a | n/a | n/a |
| AES-128 | 33 | 6 | 27 | 18% | 8 | 75% | 7 | 6 | 86% | 86% | 86% |
| AES-ECB | 7 | 3 | 4 | 43% | 4 | 75% | 3 | 3 | 100% | 100% | 100% |
| DSA | 2 | 0 | 2 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| ECDH | 64 | 14 | 50 | 22% | 16 | 88% | 14 | 14 | 100% | 100% | 64% |
| ECDSA | 746 | 73 | 673 | 10% | 122 | 60% | 75 | 73 | 97% | 97% | 52% |
| Ed25519 | 85 | 15 | 70 | 18% | 15 | 100% | 16 | 15 | 94% | 94% | 31% |
| JWT-ES256 | 524 | 27 | 497 | 5% | 30 | 90% | 29 | 27 | 93% | 93% | 76% |
| JWT-RS256 | 593 | 47 | 546 | 8% | 55 | 85% | 48 | 47 | 98% | 98% | 56% |
| MD5 | 107 | 47 | 60 | 44% | 54 | 85% | 47 | 47 | 100% | 98% | 55% |
| RSA | 667 | 43 | 624 | 6% | 43 | 98% | 43 | 43 | 100% | 98% | 91% |
| RSA-Signature | 306 | 55 | 251 | 18% | 63 | 87% | 57 | 55 | 96% | 96% | 47% |
| SHA-1 | 314 | 21 | 293 | 7% | 27 | 78% | 21 | 21 | 100% | 100% | 67% |
| TLS-1.2 | 1 | 1 | 0 | 100% | 1 | 100% | 2 | 1 | 50% | 50% | 0% |
| TLS-Legacy | 6 | 2 | 4 | 33% | 4 | 50% | 2 | 2 | 100% | 100% | 100% |
| Weak-KDF | 6 | 4 | 2 | 67% | 4 | 100% | 4 | 4 | 100% | 100% | 75% |
| Weak-PRNG | 22 | 14 | 8 | 64% | 15 | 93% | 14 | 14 | 100% | 100% | 21% |

## By language

| Language | Hits | Real | Noise | Precision | Shown¹ | Precision shown | Real uses | Found | Recall | Recall shown | Recall@15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| c | 126 | 25 | 101 | 20% | 43 | 58% | 28 | 25 | 89% | 89% | 64% |
| cpp | 174 | 0 | 174 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |
| csharp | 583 | 21 | 562 | 4% | 22 | 95% | 26 | 21 | 81% | 81% | 42% |
| go | 632 | 77 | 555 | 12% | 119 | 65% | 77 | 77 | 100% | 100% | 49% |
| java | 743 | 53 | 690 | 7% | 68 | 78% | 53 | 53 | 100% | 100% | 62% |
| javascript | 148 | 26 | 122 | 18% | 29 | 90% | 27 | 26 | 96% | 96% | 81% |
| json | 8 | 1 | 7 | 12% | 1 | 100% | 1 | 1 | 100% | 100% | 0% |
| kotlin | 74 | 23 | 51 | 31% | 28 | 82% | 24 | 23 | 96% | 96% | 79% |
| pem | 144 | 4 | 140 | 3% | 4 | 100% | 4 | 4 | 100% | 100% | 100% |
| php | 38 | 36 | 2 | 95% | 35 | 100% | 36 | 36 | 100% | 97% | 42% |
| python | 9 | 6 | 3 | 67% | 6 | 100% | 6 | 6 | 100% | 100% | 100% |
| ruby | 9 | 5 | 4 | 56% | 5 | 100% | 5 | 5 | 100% | 100% | 100% |
| rust | 320 | 63 | 257 | 20% | 68 | 93% | 63 | 63 | 100% | 100% | 46% |
| terraform | 2 | 2 | 0 | 100% | 2 | 100% | 2 | 2 | 100% | 100% | 100% |
| typescript | 315 | 30 | 285 | 10% | 32 | 91% | 30 | 30 | 100% | 97% | 77% |
| xml | 161 | 0 | 161 | 0% | 0 | n/a | 0 | 0 | n/a | n/a | n/a |

## Corpus

| Repository | Commit | Files scanned | Scan time |
|---|---|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat) | `2aa4cc14f251` | 171 | 1.5 s |
| [nodegoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e` | 53 | 0.4 s |
| [dvna](https://github.com/appsecco/dvna) | `9ba473add536` | 15 | 0.1 s |
| [juice-shop](https://github.com/juice-shop/juice-shop) | `ab1f9935be5a` | 895 | 34.0 s |
| [dvws-node](https://github.com/snoopysecurity/dvws-node) | `4221c04f1329` | 84 | 1.2 s |
| [node-saml](https://github.com/node-saml/node-saml) | `3d083fb2e557` | 115 | 5.7 s |
| [node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | `b924272f2919` | 69 | 0.7 s |
| [openid-client](https://github.com/panva/openid-client) | `0aff2a7d24ea` | 147 | 1.9 s |
| [web-push](https://github.com/web-push-libs/web-push) | `5cecd530ab2a` | 25 | 0.5 s |
| [java-jwt](https://github.com/auth0/java-jwt) | `46c4416d03dc` | 97 | 3.0 s |
| [kjwt](https://github.com/nefilim/kjwt) | `4fca24e47bcf` | 19 | 0.5 s |
| [webgoat](https://github.com/WebGoat/WebGoat) | `c69994f6c973` | 963 | 19.4 s |
| [auth0-android](https://github.com/auth0/Auth0.Android) | `bee9a8a8ff3a` | 275 | 13.8 s |
| [govwa](https://github.com/0c34/govwa) | `4058f79f31ee` | 26 | 1.6 s |
| [golang-jwt](https://github.com/golang-jwt/jwt) | `fbcecfe98dc2` | 61 | 2.5 s |
| [go-webauthn](https://github.com/go-webauthn/webauthn) | `e1c5719e0530` | 177 | 14.7 s |
| [certmagic](https://github.com/caddyserver/certmagic) | `39d4023d8819` | 48 | 1.6 s |
| [webgoat-net](https://github.com/jerryhoff/WebGoat.NET) | `1c6cab19f902` | 167 | 1.3 s |
| [jwt-dotnet](https://github.com/jwt-dotnet/jwt) | `4f939f68f991` | 124 | 1.4 s |
| [auth0-dotnet](https://github.com/auth0/auth0.net) | `e9321067f345` | 5001 | 44.7 s |
| [hiredis](https://github.com/redis/hiredis) | `19a4db2a35f5` | 55 | 1.6 s |
| [jwt-cpp](https://github.com/Thalhammer/jwt-cpp) | `c0aae33df51c` | 58 | 1.5 s |
| [dvwa](https://github.com/digininja/DVWA) | `5c41a21910ff` | 191 | 1.0 s |
| [railsgoat](https://github.com/OWASP/railsgoat) | `f5951f13089d` | 144 | 1.1 s |
| [paho-mqtt-c](https://github.com/eclipse-paho/paho.mqtt.c) | `3d4c01fa50d9` | 360 | 8.5 s |
| [jsonwebtoken](https://github.com/Keats/jsonwebtoken) | `086698c51620` | 61 | 0.6 s |
| [vaultwarden](https://github.com/dani-garcia/vaultwarden) | `8c567d959512` | 125 | 6.5 s |
| [rage](https://github.com/str4d/rage) | `39ca692d9aa5` | 129 | 1.7 s |
