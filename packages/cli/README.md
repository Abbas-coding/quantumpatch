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

## Docker image

Build the multi-stage, non-root CLI image from the repository root:

```bash
docker build -f packages/cli/Dockerfile -t quantumpatch-cli:local .
```

Run an offline scan against any local repository mounted read-only:

```bash
docker run --rm --network none -v "$PWD:/workspace:ro" quantumpatch-cli:local scan /workspace
```

The container runs as unprivileged user `quantumpatch` (UID `10001`), uses a digest-pinned Python base image, bundles the Tree-sitter parsers offline, and has no network-dependent entrypoint.
