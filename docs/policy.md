# Settings file (`quantumpatch.yaml`)

You don't need this file. Without it, everything is reported and nothing fails. Add it when you want your own rules:

```bash
quantumpatch init .
```

It belongs in the top folder of your project, in git, so the command line, your CI and the web app all follow the same
rules. Every part is optional.

## Ignore folders

```yaml
ignore_paths:
  - "legacy/**"
  - "**/*.test.ts"
```

`*` matches within a folder, `**` across folders. Paths start at the top of the project; only a name with a wildcard and no
folder, like `*.pb.go`, matches everywhere.

## Accept a finding

You looked at it, and it's fine for now. Say so, and why:

```yaml
suppressions:
  - file_path: "src/cache.py"
    algorithm: "MD5"
    reason: "Only names cache files, nothing secret"
    expires: "2027-12-31"
```

`algorithm` must be written as in the report. After the `expires` date the finding comes back, so a "later" can't be
forgotten; without a date it stays accepted.

## Say how long your data must stay secret

The longer, the more urgent "record now, read later" becomes. Between 1 and 50 years; the default is 10:

```yaml
data_shelf_life_years: 5
path_shelf_life:
  "medical/**": 30
```

## Decide what fails a build

```yaml
gates:
  fail_on_new_tier1: true       # new easy-to-fix problems, when only checking changes (--diff)
  fail_on_tier1: false          # any easy-to-fix problem, old ones too
  min_readiness_score: 60
  block_algorithms: [DES, RC4]  # never, anywhere
```

## Choose whose rules to follow

```yaml
compliance_profile: NIST_PQC
```

`NIST_PQC` is the default. `CNSA_2_0` is for US national security systems and stricter. `EU_PQC` follows the European
roadmap. This changes how findings are scored, not which ones are found.

## Allow bigger fixes

The web app can open pull requests for [Tier 2 changes](results.md#what-can-be-fixed-automatically). They are **off**
until you allow them here:

```yaml
tier2:
  auto_pr: true
  allowed_classes: [config]     # config = server settings (2a); add in_repo for AI-written changes (2b)
  runtime:
    openssl: "3.5"              # the version on your server: run `openssl version` there
```

| Setting | Default | Meaning |
|---|---|---|
| `auto_pr` | `false` | Allow these pull requests at all |
| `allowed_classes` | `[config, in_repo]` | Which kinds. Changes that need a data migration (2c) can't be allowed |
| `require_tests` | `true` | 2b: only if tests cover the code being changed |
| `require_hybrid` | `true` | Keep today's algorithm next to the new one |
| `max_files_changed` | `10` | The largest change you want to review |
| `runtime.openssl`, `runtime.go` | *(unknown)* | Versions on your servers that can't be seen in the code |

In a pull request, our GitHub and GitLab integrations use this file from the **main** branch. Nobody can loosen the
rules in the same pull request that breaks them.
