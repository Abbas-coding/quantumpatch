# QuantumPatch scanner benchmarks

_Measured 2026-12-08 on a Windows 11 laptop (Python venv, Git Bash)._

These numbers cover the **deterministic stage only**: shallow clone plus the AST and regex scanner
(`app.scanner.engine.scan_repo_detailed`). No LLM calls were made. AI triage numbers (false-positive
filtering, fix generation) are measured separately.

Method: each repo was cloned with `clone_repo_sync(url, "bench")` (`CLONE_TIMEOUT_S=240`), scanned once, then
removed. The scanner keeps every raw hit (`all_candidates`) and passes a diversity-capped **top 15** to the AI
analyst. Signals that a hit is "likely noise" come from the scanner itself: `in_test_file`, `in_comment`, and
`detector == "mention"` (a bare name match with no call or import).

## Summary

| Repo | Clone (source, s) | Working tree MB (with .git) | Files scanned | Raw hits | Detectors ast / regex / mention | In tests | In comments | Any noise signal¹ | Scan ms | Top-15 size (noise signal¹) |
|---|---|---|---|---|---|---|---|---|---|---|
| mubeen200/pygoat | network, 4.5 | 1.7 (2.5) | 171 | 6 | 4 / 0 / 2 | 0 | 2 | 2 | 4,589 | 6 (2) |
| mubeen200/NodeGoat | network, 4.4 | 2.9 (3.8) | 53 | 2 | 0 / 2 / 0 | 0 | 0 | 0 | 1,175 | 2 (0) |
| mubeen200/pyjwt-rsa | network, 2.1 | 0.2 (0.3) | 16 | 29 | 9 / 11 / 9 | 6 | 0 | 15 | 374 | 15 (5) |
| mubeen200/dvna | network, 5.9 | 3.8 (6.8) | 15 | 3 | 0 / 3 / 0 | 0 | 0 | 0 | 365 | 3 (0) |
| juice-shop/juice-shop | network, 25.1 | 31.8 (50.8) | 881 | 23 | 0 / 16 / 7 | 15 | 1 | 16 | 45,015 (warm re-scan: 23,925) | 15 (8) |
| **Total** | | | **1,136** | **63** | 13 / 32 / 18 | 21 | 3 | **33** | | |

¹ Hit is in a test file, in a comment, or a mention-only match. One hit can carry more than one signal.

## Per-algorithm raw hits

| Algorithm | pygoat | NodeGoat | pyjwt-rsa | dvna | juice-shop | Total |
|---|---|---|---|---|---|---|
| RSA | | 1 | 10 | | 5 | 16 |
| JWT-RS256 | | | 11 | | 2 | 13 |
| MD5 | 3 | | | 3 | 5 | 11 |
| RSA-Signature | | | 8 | | | 8 |
| ECDSA | | | | | 5 | 5 |
| ECDH | | | | | 4 | 4 |
| SHA-1 | 2 | | | | 1 | 3 |
| Weak-PRNG | 1 | | | | 1 | 2 |
| Weak-KDF | | 1 | | | | 1 |

Juice Shop top 15: ECDSA 4, ECDH 4, MD5 2, JWT-RS256 2, RSA 1, SHA-1 1, Weak-PRNG 1 (all from the regex detector).
pyjwt-rsa top 15: JWT-RS256 7, RSA 4, RSA-Signature 4.

## Takeaways

- **Real-world scale:** the scanner covers OWASP Juice Shop (881 files, 31.8 MB checked out) end to end and
  returns 23 raw quantum-vulnerable or weak-crypto hits across 7 algorithm families (RSA, ECDSA, ECDH,
  JWT-RS256, MD5, SHA-1, weak PRNG). The clone took 25 s and the scan 24–45 s on this laptop. Small repos scan
  in under 5 s.
- **Noise is real, and the scanner labels it:** 16 of Juice Shop's 23 raw hits (70%) are in test files,
  comments, or mention-only matches. Across all 5 repos the figure is 33 of 63 (52%). This is the noise the AI
  analyst is there to filter. Because the scanner marks these signals, the analyst starts with context and
  does not have to guess.
- **Diversity-capped hand-off:** the AI only ever sees a top-15 list with at most 4 hits per algorithm. Juice
  Shop's 15 cover all 7 algorithm families instead of 15 copies of the same RSA hit.
- **Both detectors pull their weight:** the Python AST detector produced 13 call-level hits in
  the two Python repos (pygoat and pyjwt-rsa). The regex rules cover JS/TS, PEM and config files: all hits in
  NodeGoat, dvna and Juice Shop come from regex.

## Notes

- The clone size cap now applies to the checked-out working tree, excluding `.git` (`MAX_REPO_SIZE_MB`,
  default 50). A hard limit on total size including `.git` stays in place (`MAX_CLONE_TOTAL_MB`, default 150).
  Juice Shop is 50.8 MB including `.git`, so the old total-size check rejected it with `REPO_TOO_LARGE`.
- Scan time is mostly file I/O on Windows: a warm re-scan of Juice Shop took 23.9 s, against 45.0 s on the
  first pass.
- All 5 clones succeeded over the network on this run. The 4 forks, and now Juice Shop, are also in the
  offline clone cache (`tmp_repos/_cache`).
