# Understanding your results

You ran a scan and got a list. This page explains it in plain words, using this example:

```text
QuantumPatch PQC Scan (NIST_PQC) | Readiness: 48.1/100 | Findings: 4 (suppressed: 0)
WAVE  TIER              ALGORITHM       RISK   LOCATION                           TARGET
----------------------------------------------------------------------------------------
W1    tier_1_auto       MD5             53.9   src/auth.py:10                     SHA-256 (or Argon2id/bcrypt for passwords)
W2    tier_2_review     JWT-RS256       53.9   src/session.js:3                   ML-DSA-65 JWS (draft-ietf-cose-dilithium)
W2    tier_2a (preview) ECDH            53.9   deploy/nginx.conf:4                X25519MLKEM768 hybrid / ML-KEM-768 (FIPS 203)
W3    tier_2c           SHA-1           43.1   src/auth.py:6                      SHA-256 / SHA-384
```

## What should I do first?

1. **Run `quantumpatch fix .`** It repairs the `tier_1_auto` lines. Look at the changes with `git diff` and run your
   tests, as you would for any change.
2. **Look at what's left, top to bottom.** The list is already in the order we suggest.
3. **For a `tier_2c` line, follow its migration plan.** `quantumpatch fix .` prints it. Don't just swap the algorithm:
   something depends on it.
4. **Not a real problem in your case?** [Record why](policy.md#accept-a-finding) and it stops showing up.

## Two kinds of problem

- **Broken later, by quantum computers:** RSA, and everything with "EC", "DH" or "Ed25519" in its name. They are fine
  against today's computers. The danger is **"harvest now, decrypt later"**: someone records your encrypted data today
  and reads it when they can. That makes *key exchange* (how two sides agree on a secret, usually `ECDH`) urgent, because
  recordings can't be taken back. *Signatures* (proving who signed something, like `JWT-RS256`) can't be broken
  backwards in time, so they matter from the day such computers exist, but take long to replace.
- **Weak already, today:** MD5, SHA-1, DES, RC4, old TLS versions, predictable random numbers. No quantum computer needed.

## What the columns mean

**WAVE: when to deal with it.**

| | Meaning |
|---|---|
| **W1** | Now. The fix is simple and can be automatic |
| **W2** | Plan it next. High risk, and needs thought |
| **W3** | Later. Lower risk, or a longer migration |

**TIER: who can fix it.** See the next section.

**RISK: 0 to 100.** How broken the algorithm is, times how urgent (how long your data must stay secret), times how
exposed the code is. From 70 it counts as critical, from 45 high, from 22 medium.

**TARGET: what to use instead.** The usual replacements:

| Name | What it's for |
|---|---|
| **ML-KEM** (`X25519MLKEM768` together with today's method) | Agreeing on a secret, e.g. for HTTPS |
| **ML-DSA** | Signatures, e.g. for login tokens |
| **SHA-256** | Fingerprints of data |
| **Argon2id, bcrypt** | Storing passwords |

**Readiness: 0 to 100.** 100 means nothing was found. It drops with every finding, and faster for serious ones. Use it
to see whether you're improving; it is not a certificate.

## What can be fixed automatically?

| Tier | In plain words | What QuantumPatch does |
|---|---|---|
| `tier_1_auto` | A safe one-for-one replacement | Fixes it with `quantumpatch fix .` or in the web app. Rule-based, checked, and undone if a check fails |
| `tier_2a` *(preview)* | One setting: your server can offer a quantum-safe option **as well as** today's, so older visitors still connect | The web app opens a pull request, once you allow it and your server's version supports it. Covers nginx, Go and OpenSSL settings |
| `tier_2b` *(beta)* | Your own code signs *and* checks something, so both sides can change together | The web app has an AI write the change and tests it. The new signatures stay switched off until you turn them on. Go only so far |
| `tier_2c` | Something depends on the old algorithm: stored passwords, saved files, another company's system | Never automatic. You get a migration plan |
| `tier_2_review` | It needs a design decision by a person | Shows the problem and the replacement |

The web app shows `tier_1_auto` as **Automatic**, `tier_2a` as **Settings change**, `tier_2b` as **Code change**,
`tier_2c` as **Needs a plan** and `tier_2_review` as **You review**.

Tier 2 pull requests are off until you [allow them](policy.md#allow-bigger-fixes).

## Common questions

**Why did it refuse to fix something so simple?**
Because swapping it would break something. If `hash_password()` changes from SHA-1 to something better, every stored
password stops matching and nobody can sign in. The migration plan replaces them step by step, as people sign in.

**Is my SHA-256 or AES-256 affected?**
No. Quantum computers weaken them a little, not enough to matter. QuantumPatch doesn't report them.

**It reported something in a test or a comment.**
Those are hidden by default. `--include-noise` shows them. If one still appears, please
[tell us](https://github.com/Abbas-coding/quantumpatch/issues/new?template=false_positive.yml).

**It found nothing. Am I safe?**
It's a good sign. But a scanner can miss things: code it can't see (a closed library, a cloud service's own settings), or
a pattern it doesn't know. Folders with other people's code, such as `node_modules`, are skipped; `quantumpatch deps .`
checks your dependencies instead.

**When will quantum computers be able to do this?**
Nobody knows. That's why the dates that matter are the ones you can plan around: NIST deprecates RSA and
elliptic-curve algorithms after 2030 and disallows them after 2035
([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)). Changing this in a real system often takes years.
