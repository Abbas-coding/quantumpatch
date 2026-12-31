# Command line guide

`quantumpatch` runs on your computer. It needs no account and no AI. Nothing is sent anywhere, except by `tls-probe`,
which connects to the website you name.

- [Install](#install)
- [Scan a project](#scan-a-project)
- [Fix the easy ones](#fix-the-easy-ones)
- [Look only at what changed](#look-only-at-what-changed)
- [Check a live website](#check-a-live-website)
- [Check your dependencies](#check-your-dependencies)
- [Make an inventory for an audit](#make-an-inventory-for-an-audit)
- [Make other reports](#make-other-reports)
- [Fail a build](#fail-a-build)
- [Set your own rules](#set-your-own-rules)
- [Every option](#every-option)
- [When something goes wrong](#when-something-goes-wrong)

## Install

You need Python 3.11 or newer. To try it without installing (needs
[uv](https://docs.astral.sh/uv/getting-started/installation/)):

```bash
uvx quantumpatch scan .
```

To install it:

```bash
pipx install quantumpatch        # or: uv tool install quantumpatch, or: pip install quantumpatch
```

Update it with `pipx upgrade quantumpatch` (or `uv tool upgrade quantumpatch`).

## Scan a project

```bash
cd my-project
quantumpatch scan .
```

This only reads. You get a list, most urgent first. [Understanding your results](results.md) explains every column.

## Fix the easy ones

Look first, without changing anything:

```bash
quantumpatch fix . --dry-run
```

Then do it, and review the result like any other change:

```bash
quantumpatch fix .
git diff
```

Only the safe, rule-based replacements (`tier_1_auto`) are made. Anything else is listed as `declined`, with the reason:

```text
Readiness Score: 48.1 -> 57.5 (applied)
  [applied] src/auth.py:10 (MD5)
  [declined] src/auth.py:6 (SHA-1) — Tier-2c, existing data depends on it: it hashes a password (hash_password):
      stored hashes would stop matching at login
      Migration plan: Rehash on login: keep verifying the old hash, and when a user signs in successfully store a
      new Argon2id (or bcrypt) hash …
```

With Docker running, `quantumpatch fix . --sandbox` also builds and tests your project afterwards, cut off from the
network, and undoes the fixes if they break it.

## Look only at what changed

Everything your branch adds, compared with `main`:

```bash
quantumpatch scan . --diff origin/main...HEAD
```

Good for older projects: you stop new problems without having to fix the old ones first.

## Check a live website

```bash
quantumpatch tls-probe example.com
```

```text
example.com:443 | TLS=TLSv1.3 | PQC Hybrid=True (X25519MLKEM768) | Cert=ECDSA P-256
Verdict: Quantum-safe key exchange (X25519MLKEM768); still accepts TLSv1.0/TLSv1.1; certificate still classical ECDSA P-256 - plan ML-DSA certs
```

`PQC Hybrid=True` is what you want: traffic recorded today stays unreadable later. A classical certificate is normal for
now. Only public addresses can be checked. `--port 8443` checks another port.

## Check your dependencies

```bash
quantumpatch deps .
```

Lists the cryptography libraries your project uses, and whether they are ready for quantum-safe algorithms.

## Make an inventory for an audit

A CBOM (cryptographic bill of materials) lists every algorithm your project uses and where. Auditors and customers
increasingly ask for one. This writes it in the standard CycloneDX 1.6 format:

```bash
quantumpatch cbom . --out cbom.json --validate
```

## Make other reports

```bash
quantumpatch scan . --format markdown --out report.md       # a summary for people
quantumpatch scan . --format sarif --out results.sarif      # for GitHub code scanning and other security tools
quantumpatch scan . --format json --out results.json        # for your own scripts
```

## Fail a build

`scan` ends with exit code `1` when a rule you set is broken, and prints which one. So it can stop a build by itself:

```bash
quantumpatch scan . --diff origin/main...HEAD --fail-on-tier1    # no new easy-to-fix problems
quantumpatch scan . --fail-on-severity high                      # nothing high or critical
quantumpatch scan . --min-score 60                               # readiness must be at least 60
```

| Exit code | Meaning |
|---|---|
| `0` | Fine |
| `1` | A rule was broken, or something went wrong. The message says which |
| `2` | The command was typed wrong |

Ready-made setups for GitHub and GitLab: [In your CI](ci.md).

## Set your own rules

```bash
quantumpatch init .
```

This creates `quantumpatch.yaml`, where you can ignore folders, accept a known risk, and set the rules for your builds.
See [Settings file](policy.md).

## Every option

`quantumpatch COMMAND --help` prints these too. `[PATH]` is the folder, and defaults to the current one.

### `quantumpatch scan [PATH]`

| Option | What it does |
|---|---|
| `--diff REF` | Only what changed, e.g. `origin/main...HEAD` |
| `--format` | `table` (default), `markdown`, `json` or `sarif` |
| `--out FILE` | Write the report to a file |
| `--cbom-out FILE` | Also write a CBOM |
| `--markdown-summary FILE` | Also write a short summary for a pull request comment |
| `--metrics-out FILE` | Also write the numbers as JSON |
| `--fail-on-tier1` | Fail if anything easy to fix is left |
| `--fail-on-severity LEVEL` | Fail at `low`, `medium`, `high` or `critical` and above |
| `--fail-on-wave N` | Fail if anything is in wave N or earlier (`1`, `2` or `3`) |
| `--min-score N` | Fail if readiness is below N |
| `--shelf-life YEARS` | How long your data must stay secret (default 10). Longer makes findings more urgent |
| `--profile` | Whose rules to score by: `NIST_PQC` (default), `CNSA_2_0` (US national security systems) or `EU_PQC` |
| `--config FILE` | Use this settings file instead of `quantumpatch.yaml` |
| `--include-noise` | Also show hits in tests, comments and documentation |
| `--repo-url URL` | The project's address, to put in the reports |
| `--max-sarif-results N` | Limit for SARIF files (default 5000, GitHub's maximum; `0` for no limit) |
| `--policy-changed-warning TEXT` | Used by our CI integrations: a notice to add to the summary |

### `quantumpatch fix [PATH]`

| Option | What it does |
|---|---|
| `--dry-run` | Show what would change, without changing it |
| `--sandbox` | Build and test afterwards in Docker, and undo fixes that break something |
| `--json` | Print the result as JSON |
| `--config FILE` | Use this settings file |
| `--verify` / `--no-verify` | Check each fix (on by default; leave it on) |
| `--tier1` / `--no-tier1` | Make the simple fixes (on by default) |

### `quantumpatch cbom [PATH]`

| Option | What it does |
|---|---|
| `--out FILE` | Where to write it |
| `--validate` | Check that the result has the required structure |
| `--repo-url URL`, `--profile`, `--shelf-life YEARS`, `--include-noise` | As for `scan` |

### `quantumpatch deps [PATH]`

`--json` prints the result as JSON.

### `quantumpatch tls-probe DOMAIN`

| Option | What it does |
|---|---|
| `--port N` | Another port than 443 |
| `--require-pqc` | Exit with `1` unless quantum-safe key exchange works |
| `--no-legacy` | Exit with `1` if TLS 1.0 or 1.1 is still accepted |
| `--json` | Print the result as JSON |

### `quantumpatch init [PATH]`

`--force` replaces an existing `quantumpatch.yaml`.

## When something goes wrong

| What you see | What to do |
|---|---|
| `command not found: quantumpatch` | Run `pipx ensurepath`, then open a new terminal |
| `git diff failed: … unknown revision` | The branch isn't there yet. Run `git fetch origin main` first |
| The scan ends with exit code `1` | A rule was broken; the reasons are printed. Your `quantumpatch.yaml` may set one |
| Too many results | Start with `--diff`, or [ignore folders](policy.md#ignore-folders) |
| A result is wrong | [Tell us](https://github.com/Abbas-coding/quantumpatch/issues/new?template=false_positive.yml), with the line of code |
