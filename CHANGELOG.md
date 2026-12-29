# Changelog

All notable changes to QuantumPatch: the packages `quantumpatch` (the command line), `quantumpatch-engine` and `quantumpatch-mcp`, and the self-hosted web app images. They all share one version number.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/). While the version starts with 0, minor releases may change commands, output formats and settings.

## [Unreleased]

## [0.1.0] - 2026-12-23

First public release (alpha).

### Added
- **Scanner:** quantum-vulnerable and weak cryptography in Python, JS/TS, Go, Java, Kotlin, C#, C/C++, PHP and Ruby, in nginx, Terraform and Kubernetes settings, in keys and certificates, and in dependencies. Works offline and without AI.
- **Reports:** CycloneDX 1.6 CBOM, SARIF 2.1.0, a readiness score and migration waves.
- **Safe fixes (Tier 1):** rule-based, checked by syntax and a re-scan, and optionally built and tested in a network-less Docker sandbox.
- **Tier 2a (preview):** hybrid post-quantum key exchange (`X25519MLKEM768`) for nginx, Go and OpenSSL settings.
- **Tier 2b (beta):** AI-written migrations of a Go service's own signatures to ML-DSA, off by default and always a separate pull request to review.
- **`quantumpatch`** on the command line, with policy gates for CI, and a live TLS probe.
- **`quantumpatch-mcp`** for Claude Code, Cursor and other agents, local or shared by a team over HTTP.
- **Self-hosted web app** for a team: images for Intel/AMD and ARM, started from one file ([guide](deploy/README.md)). Findings, AI triage with your own provider, fixes and GitHub pull requests.
- GitHub Action, GitLab CI template, and plugins for Claude Code, Codex and Antigravity (from this repository).

### Security
- Packages and images are built by GitHub Actions from this repository and carry signed provenance; no upload tokens exist.
- The MCP server over HTTP needs an API key, checks the request's origin, and limits size and rate; `--allowed-roots` restricts which folders it can read.
- The TLS probe only connects to public addresses it has checked.

### Known limits
- The web app scans public GitHub repositories only; use the command line for private code.
- Tier 2b needs Docker next to the API, so it doesn't run inside the published web app images.
- Only tested on Linux so far; reports from macOS and Windows are welcome.
