# QuantumPatch GitHub Action

Runs deterministic Post-Quantum Cryptography scanning in GitHub Actions, exports **SARIF 2.1.0** (for GitHub Code Scanning) and **CycloneDX 1.6 CBOM**, posts/updates a sticky PR readiness comment, and enforces policy gates (`quantumpatch.yaml`, severity, migration wave, Tier-1, or minimum readiness score).

Licensed under **Apache-2.0** (see [`../LICENSE`](../LICENSE)).

> **Pre-release status:** Not yet published to the GitHub Marketplace while the project name is being finalized. Reference the action via `Abbas-coding/quantumpatch/integrations/github-action@main` (or pin a commit SHA).

## Quickstart (PR diff gate)

```yaml
name: QuantumPatch PQC Gate

on:
  pull_request:
    branches: [ main ]

permissions:
  contents: read
  security-events: write   # required when upload-sarif is "true"
  pull-requests: write     # required when comment-pr is "true"

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0   # required for diff scans
      - uses: Abbas-coding/quantumpatch/integrations/github-action@main
        with:
          diff: origin/${{ github.base_ref }}...HEAD
          fail-on-tier1: "true"
          fail-on-severity: high
          min-readiness-score: "60"
```

## Policy-gate examples

### Fail by severity or migration wave

```yaml
- uses: Abbas-coding/quantumpatch/integrations/github-action@main
  with:
    diff: origin/${{ github.base_ref }}...HEAD
    fail-on-severity: critical   # critical | high | medium | low
    fail-on-wave: "1"            # 1 (urgent/Tier-1) | 2 (asymmetric PQC) | 3 (all)
```

### Enforce a `quantumpatch.yaml` policy file

Leave `compliance-profile` and `shelf-life` unset so values from `quantumpatch.yaml` (compliance profile, per-path shelf life, blocked algorithms, and time-boxed suppressions) take effect automatically:

```yaml
- uses: Abbas-coding/quantumpatch/integrations/github-action@main
  with:
    config: quantumpatch.yaml
```

### Consume outputs in downstream steps

```yaml
- id: pqc
  uses: Abbas-coding/quantumpatch/integrations/github-action@main
  continue-on-error: true
  with:
    fail-on-tier1: "true"

- name: Print readiness summary
  run: |
    echo "Readiness score: ${{ steps.pqc.outputs.readiness-score }}"
    echo "Findings: ${{ steps.pqc.outputs.findings-count }} (Tier-1: ${{ steps.pqc.outputs.tier1-count }}, Tier-2: ${{ steps.pqc.outputs.tier2-count }})"
    echo "Gate passed: ${{ steps.pqc.outputs.gate-passed }}"
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Workspace path to scan |
| `diff` | `""` | Optional git diff ref for incremental PR scanning (e.g. `origin/main...HEAD`; requires `fetch-depth: 0`) |
| `config` | `""` | Optional path to `quantumpatch.yaml` policy config (auto-discovered at repo root when omitted) |
| `compliance-profile` | `""` | Optional compliance profile override (`NIST_PQC`, `CNSA_2_0`, or `EU_PQC`; defaults to `quantumpatch.yaml` or `NIST_PQC`) |
| `shelf-life` | `""` | Optional data shelf-life years override (`1`–`50`; defaults to `quantumpatch.yaml` or `10`) |
| `min-readiness-score` | `""` | Minimum readiness score required to pass gate (`0`–`100`) |
| `fail-on-tier1` | `"false"` | Fail gate if any active Tier-1 finding remains (`"true"` / `"false"`) |
| `fail-on-severity` | `""` | Fail gate if any active finding is at or above `critical`, `high`, `medium`, or `low` |
| `fail-on-wave` | `""` | Fail gate if any active finding is in migration wave `<= N` (`"1"`, `"2"`, or `"3"`) |
| `include-noise` | `"false"` | Include `likely_noise` findings that are hidden by default (`"true"` / `"false"`) |
| `sarif-file` | `quantumpatch-results.sarif` | Output SARIF 2.1.0 path |
| `cbom-file` | `quantumpatch-cbom.json` | Output CycloneDX 1.6 CBOM path |
| `upload-sarif` | `"true"` | Upload SARIF 2.1.0 to GitHub Code Scanning (`"true"` / `"false"`) |
| `comment-pr` | `"true"` | Post or update the sticky PR readiness summary comment on `pull_request` events (`"true"` / `"false"`) |
| `python-version` | `"3.13"` | Python version passed to `actions/setup-python` |

## Outputs

| Output | Description |
|---|---|
| `readiness-score` | Quantum readiness score (`0`–`100`) |
| `findings-count` | Number of active confirmed findings |
| `tier1-count` | Number of active Tier-1 (auto-fixable) findings |
| `tier2-count` | Number of active Tier-2 (asymmetric review) findings |
| `noise-hidden-count` | Number of `likely_noise` findings hidden from results |
| `sarif-file` | Path to generated SARIF 2.1.0 file |
| `cbom-file` | Path to generated CycloneDX 1.6 CBOM file |
| `gate-passed` | Whether all configured policy gates passed (`"true"` / `"false"`) |

## Required permissions

- `contents: read` — checkout repository files and git history.
- `security-events: write` — upload SARIF results when `upload-sarif: "true"`.
- `pull-requests: write` — create/update the sticky PR comment when `comment-pr: "true"`.

## Planned `v1` Marketplace release layout (not published yet)

GitHub Marketplace listings require `action.yml` at the **root** of the published repository. When the final project name is locked and PyPI packages are published, the `v1` release layout will be:

1. **Dedicated action repository** (or release branch synced from `integrations/github-action/`) with `action.yml`, `README.md`, and `LICENSE` at the repository root, installing the pinned PyPI release of `quantumpatch-cli[parsers]`.
2. **Semantic tags + floating major tag:**
   - Immutable patch releases: `v1.0.0`, `v1.0.1`, `v1.1.0`
   - Moving major tag: `v1` updated on each backwards-compatible `v1.x.y` release
3. **Consumer usage once published:**
   ```yaml
   - uses: <org>/<action-repo>@v1       # tracks latest v1.x.y
   # or pin an exact release / commit SHA for strict supply-chain pinning:
   - uses: <org>/<action-repo>@v1.0.0
   ```
