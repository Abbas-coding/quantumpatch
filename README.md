# QuantumPatch

**Find and fix quantum-vulnerable cryptography in your code — before "harvest now, decrypt later" makes it a breach.**

QuantumPatch scans a codebase for cryptography that quantum computers will break (RSA, ECDH/ECDSA, DH) and
classical cryptography that is already weak (MD5, SHA-1, DES/3DES, RC4, AES-ECB, legacy TLS, non-cryptographic
randomness). It scores each finding by harvest-now-decrypt-later risk, groups them into migration waves,
produces a CycloneDX 1.6 cryptographic bill of materials (CBOM), and generates fixes:

- **Tier-1** — safe drop-in upgrades (e.g. MD5 → SHA-256, TLS floor → 1.3) that are applied, syntax-checked and
  re-scanned automatically.
- **Tier-2** — post-quantum migrations to NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA) proposed as reviewable
  diffs with a migration plan.

> **Status: early alpha (0.x).** APIs, rules and output formats may change between releases.
> Packages are not yet published to PyPI or the GitHub Marketplace — install from source as shown below.

## Ways to use it

| Surface | Best for |
|---|---|
| **CLI** (`quantumpatch`) | Local scans, CBOM/SARIF export, scripting |
| **GitHub Action / GitLab CI** | PR gates, SARIF in GitHub code scanning, sticky PR summary |
| **MCP server** (`quantumpatch-mcp`) | Catching weak crypto inside Claude Code, Cursor, Windsurf, VS Code |
| **Self-hosted app** (`backend` + `frontend`) | Teams: repos, live scan trace, fix PRs, TLS endpoint monitoring |

The deterministic scanner, CBOM and SARIF output need **no LLM and no API key**. AI triage and fix generation use
**your own LLM provider key** (any OpenAI-compatible endpoint, e.g. Gemini, OpenAI, Groq, OpenRouter, or a local model).

## Quickstart

### CLI

```bash
git clone https://github.com/Abbas-coding/quantumpatch.git && cd quantumpatch
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
pip install "./packages/engine[parsers]" ./packages/cli

quantumpatch scan .                                   # table of findings + readiness score
quantumpatch scan . --format sarif --out results.sarif --cbom-out cbom.json
quantumpatch scan . --diff origin/main...HEAD --fail-on-tier1   # PR gate: only changed lines
quantumpatch tls-probe example.com                    # TLS 1.3 + X25519MLKEM768 support
quantumpatch init                                     # write a quantumpatch.yaml policy
```

Other commands: `quantumpatch fix`, `quantumpatch cbom`, `quantumpatch deps`. Run `quantumpatch --help` for details.

To install the CLI as a standalone tool without cloning (requires [uv](https://docs.astral.sh/uv/)):

```bash
uv tool install --with "quantumpatch-engine[parsers] @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine" \
  "quantumpatch-cli @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/cli"
```

### MCP server

```bash
pip install ./packages/engine ./packages/mcp
```

```json
{
  "mcpServers": {
    "quantumpatch": { "command": "quantumpatch-mcp", "args": [] }
  }
}
```

Tools: `scan_workspace`, `scan_file`, `scan_git_diff`, `suggest_and_verify_fix`, `generate_cbom`,
`audit_crypto_dependencies`, `probe_tls_endpoint`. See [`packages/mcp/README.md`](packages/mcp/README.md).

### GitHub Action

```yaml
- uses: actions/checkout@v6
  with:
    fetch-depth: 0
- uses: Abbas-coding/quantumpatch/integrations/github-action@main
  with:
    diff: origin/${{ github.base_ref }}...HEAD
    fail-on-tier1: "true"
```

All inputs are documented in [`integrations/github-action/README.md`](integrations/github-action/README.md).
A GitLab CI template lives in [`integrations/gitlab-ci/`](integrations/gitlab-ci/).

### Self-hosted app

```bash
echo "QP_SECRET_KEY=$(openssl rand -hex 32)" > .env   # required: signs sessions and CSRF tokens
cp backend/.env.example backend/.env                 # optional: LLM provider key(s), GitHub settings
docker compose up --build                            # http://localhost
```

Authentication is always on in this setup: browsers sign in, and the CLI, CI and MCP server use API keys.
On first start, open the app and create the admin account (or set `QP_ADMIN_EMAIL` and `QP_ADMIN_PASSWORD`
in `backend/.env` to create it automatically). New people join by invitation unless you set
`QP_SIGNUP_MODE=open`. Email (SMTP settings in `backend/.env.example`) is optional: without it, admins
share invite links themselves, and a forgotten password is reset on the server with
`docker compose exec app python -m app.cli reset-password EMAIL`. "Continue with GitHub" appears once you set
`GITHUB_OAUTH_CLIENT_ID` and `GITHUB_OAUTH_CLIENT_SECRET` (see `backend/.env.example`). For local development, `QP_DEV_MODE=true` (in `backend/.env`, outside Docker) skips
sign-in. Never enable it on a server others can reach.

That starts four containers: Caddy (the only one published), the web app, the API and PostgreSQL.
Caddy sends `/api/*` to the API and everything else to the web app, so the browser, the CLI and the
MCP server all use one address (the API is at `http://localhost/api/...`). PostgreSQL stores
everything and is also the job queue and live-event channel. Database migrations run automatically.

On a server with a domain, add `QP_SITE_ADDRESS=qp.example.com` and `QP_PUBLIC_URL=https://qp.example.com`
to `.env`: Caddy then gets and renews an HTTPS certificate automatically. If port 80 is taken, set
`QP_HTTP_PORT=8080` and `QP_PUBLIC_URL=http://localhost:8080`.

To run background jobs in separate containers (e.g. on a busy instance):

```bash
QP_MODE=api docker compose --profile workers up --build --scale worker=3
```

For local development without Docker (the web app's dev server forwards `/api` to a local API),
see [`frontend/`](frontend/README.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Repository layout

```text
packages/engine/     core library: scanner, scoring, CBOM, SARIF, policy, verifier, TLS probe, LLM router
packages/cli/        quantumpatch CLI
packages/mcp/        MCP server
integrations/        GitHub Action, GitLab CI template
backend/             FastAPI server + background worker (scan & fix pipelines, GitHub PRs, multi-tenant API)
frontend/            Next.js web app
```

## Policy as code

A `quantumpatch.yaml` at the root of a repository controls compliance profile (`NIST_PQC`, `CNSA_2_0`, `EU_PQC`),
per-path data shelf life, blocked algorithms, CI fail gates and time-boxed suppressions. Generate a starter file
with `quantumpatch init`.

## Contributing

Contributions are welcome — please read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed per directory — see [LICENSE](LICENSE):

- `packages/*` and `integrations/` — **Apache-2.0**
- `backend/` and `frontend/` — **AGPL-3.0-only**
