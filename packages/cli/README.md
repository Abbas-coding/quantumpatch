# QuantumPatch

**Find the encryption in your code that quantum computers will break, and fix the parts that are safe to fix.**

Someone can record encrypted traffic today and read it years from now, when quantum computers can break it. NIST
deprecates RSA and elliptic-curve cryptography after 2030 and disallows them after 2035
([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)). The hard part is knowing where you use them. This tells you.

## Try it

No account, no AI, and your code never leaves your computer. You need Python 3.11 or newer. With
[uv](https://docs.astral.sh/uv/getting-started/installation/), nothing to install:

```bash
uvx quantumpatch scan .
```

Or install it:

```bash
pipx install quantumpatch        # or: uv tool install quantumpatch, or: pip install quantumpatch
```

## What it can do

```bash
quantumpatch scan .                          # what's there, most urgent first (only reads)
quantumpatch fix . --dry-run                 # which simple fixes would be made
quantumpatch fix .                           # make them; review with `git diff`
quantumpatch scan . --diff origin/main...HEAD --fail-on-tier1    # stop new problems in your CI
quantumpatch tls-probe example.com           # is this website ready?
quantumpatch deps .                          # are your libraries ready?
quantumpatch cbom . --out cbom.json          # an inventory for an audit (CycloneDX 1.6)
quantumpatch init .                          # a settings file for your own rules
```

`fix` only makes simple, rule-based replacements, and checks each one. If stored data or another system depends on the
old algorithm, it refuses and explains how to migrate instead.

## Guides

- [Understanding your results](https://github.com/Abbas-coding/quantumpatch/blob/main/docs/results.md): what the list means and what to do first. No cryptography knowledge needed
- [Command line guide](https://github.com/Abbas-coding/quantumpatch/blob/main/docs/cli.md): every command and option
- [Settings file](https://github.com/Abbas-coding/quantumpatch/blob/main/docs/policy.md): ignore folders, accept a risk, fail a build
- [In your CI](https://github.com/Abbas-coding/quantumpatch/blob/main/docs/ci.md): GitHub, GitLab and others
- [The web app and everything else](https://github.com/Abbas-coding/quantumpatch)

QuantumPatch is early (0.x): commands and output can still change. Something wrong or missing?
[Tell us](https://github.com/Abbas-coding/quantumpatch/issues/new/choose).

## Docker image

Build the image from the repository root and scan a folder, read-only and without any network:

```bash
docker build -f packages/cli/Dockerfile -t quantumpatch-cli:local .
docker run --rm --network none -v "$PWD:/workspace:ro" quantumpatch-cli:local scan /workspace
```
