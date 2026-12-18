# Scanner benchmarks

How accurate is the deterministic scanner? `run.py` scans a few real repositories, each pinned to an
exact commit in [`corpus.yaml`](corpus.yaml), and compares every hit with hand-written labels in
[`labels/`](labels). Latest numbers: [RESULTS.md](RESULTS.md).

```bash
pip install -e packages/engine
python packages/engine/benchmarks/run.py                     # needs git and internet the first time
python packages/engine/benchmarks/run.py --update-results    # rewrite RESULTS.md
```

- **Precision:** of the hits, the share that are real. Low precision = noise that wastes people's time.
- **Recall:** of the real uses listed in the labels, the share the scanner found. Low recall = weak
  crypto that slips through.
- **Recall@15:** the same, counting only the top 15 hits, which is all the AI analyst is shown.
- **Shown, Precision shown, Recall shown:** the same, counting only hits not marked `likely_noise`
  (comment, test file, mention-only), which is what users see by default. If "Recall shown" drops
  below "Recall", a real use is being hidden as noise.

## When the scanner changes

Every hit must have a label, or the run fails. After changing rules or detectors:

1. Run `run.py`. If it lists unlabelled hits, run it with `--write-unlabeled`: they're added to
   `labels/<repo>.yaml` with `verdict: "?"`.
2. Look at each one in the repo (cloned under `~/.cache/quantumpatch-bench`) and set `real` or `noise`,
   with a short `why`.
3. Run `--update-results` and commit the labels with RESULTS.md, so the PR shows how precision and
   recall moved.

A label whose line no longer produces a hit is fine: if it's `real`, it now counts as a miss.

## Labelling rules

A hit or a use is **real** when it belongs in a crypto inventory or needs migrating:

- code that runs a weak or quantum-vulnerable algorithm in the product or its build/release scripts
  (signing tokens with RS256, hashing passwords with MD5, release checksums with MD5);
- the place an algorithm is chosen or configured (a JWT `algorithm`, a passkey algorithm list, TLS settings);
- key and certificate material in the repo (a PEM key, a certificate and what it's signed with);
- importing a library whose only job is a weak algorithm (`require('md5')`);
- weak randomness (`random`, `Math.random`) **only when the value is a secret**: a password,
  token, API key, OTP, session id or key.

Everything else the scanner flags is **noise**:

- comments, docs and lesson text, and words in names (mention-only matches);
- tests and test fixtures, which aren't shipped (the product code they test is what counts);
- commented-out code;
- uses that aren't weak: HMAC-SHA1, bcrypt, SHA-256 checksums, random numbers that aren't secrets;
- an algorithm name used as data rather than to do crypto (comparing a token header with `'RS256'`).

One use = one place that performs, configures or stores crypto. Calls that just pass an existing key or
token along aren't counted again.

**Finding misses (recall):** after labelling the hits, search the repo for crypto APIs and key material
(hash, cipher, sign/verify, key generation, JWT, PEM headers, random) outside tests and vendored code. Add
each real use the scanner missed with `found_by: review`. Note what you deliberately didn't count in a
comment at the end of the file.

Labels are judgement calls, so each one says why. Disagree? Change it in a PR and say why.
