# QuantumPatch CLI (`quantumpatch`)

Deterministic Post-Quantum Cryptography (PQC) scanner, policy gate, CycloneDX 1.6 CBOM exporter, SARIF 2.1.0 generator, Tier-1 auto-remediator, and live TLS `X25519MLKEM768` probe.

## Usage

```bash
quantumpatch init .
quantumpatch scan . --format sarif --out results.sarif --cbom-out cbom.json
quantumpatch scan . --diff origin/main...HEAD --fail-on-tier1
quantumpatch fix . --tier1 --verify
quantumpatch cbom . --out cbom.json --validate
quantumpatch deps .
quantumpatch tls-probe cloudflare.com --require-pqc --no-legacy
```
