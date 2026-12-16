# QuantumPatch GitHub Action

Runs deterministic Post-Quantum Cryptography scanning, generates **SARIF 2.1.0** + **CycloneDX 1.6 CBOM**, posts a sticky PR readiness comment, and enforces `quantumpatch.yaml` gates.

## Example Workflow

```yaml
name: QuantumPatch PQC Gate
on:
  pull_request:
    branches: [ main ]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0
      - uses: Abbas-coding/quantumpatch/integrations/github-action@main
        with:
          diff: origin/${{ github.base_ref }}...HEAD
          compliance-profile: NIST_PQC
          min-readiness-score: "60"
          fail-on-tier1: "true"
```
