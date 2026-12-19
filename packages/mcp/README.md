# QuantumPatch MCP Server (`quantumpatch-mcp`)

Official Model Context Protocol (`mcp` SDK) server for Claude Code, OpenAI Codex, Google Antigravity, Cursor, Windsurf, and VS Code Copilot.

Supports both **local `stdio` mode** (default) and **authenticated Streamable HTTP mode** for shared team servers.

## Tools

- `scan_workspace` — Full uncapped repository PQC scan + `quantumpatch.yaml` policy evaluation & readiness score.
- `scan_file` — Path-jailed single-file PQC check while editing code.
- `scan_git_diff` — Fast incremental scan of changed lines (`HEAD` or `origin/main...HEAD`).
- `suggest_and_verify_fix` — Verifies Tier-1 patches (`py_compile` / `node --check` + crypto re-scan) and enforces Tier-2 review-only guardrails.
- `generate_cbom` — Builds CycloneDX 1.6 Cryptographic Bill of Materials JSON.
- `audit_crypto_dependencies` — Audits manifests/lockfiles for PQC readiness.
- `probe_tls_endpoint` — Live TLS 1.3 `X25519MLKEM768` + legacy protocol + DER certificate probe.

## Local mode (`stdio`, default)

Run `quantumpatch-mcp` with no flags (or `--transport stdio`).

```json
{
  "mcpServers": {
    "quantumpatch": {
      "command": "quantumpatch-mcp",
      "args": []
    }
  }
}
```

## Server mode (`streamable-http`)

Run one `quantumpatch-mcp` server for a team and connect editors over Streamable HTTP (`/mcp`).

### 1. Start the server

Streamable HTTP mode **requires** a QuantumPatch backend URL (`--backend-url` or `QP_BACKEND_URL`) to validate incoming `X-API-Key: qp_...` (or `Authorization: Bearer qp_...`) tokens against the backend's `GET /api/orgs/current` endpoint:

```bash
export QP_BACKEND_URL=https://quantumpatch.example.com
quantumpatch-mcp \
  --transport streamable-http \
  --host 0.0.0.0 \
  --port 8001 \
  --allowed-hosts "mcp.example.com:443,mcp.example.com"
```

#### Useful flags

| Flag | Default | Description |
|---|---|---|
| `--transport` | `stdio` | `stdio` or `streamable-http` |
| `--host` | `127.0.0.1` | Bind host in HTTP mode |
| `--port` | `8001` | Bind port in HTTP mode |
| `--path` | `/mcp` | Streamable HTTP endpoint path |
| `--backend-url` | `$QP_BACKEND_URL` | QuantumPatch backend base URL for API-key verification |
| `--stateless` | off | Run without server-side MCP session state (for horizontal scaling) |
| `--json-response` | off | Return `application/json` instead of SSE streams |
| `--allowed-hosts` | *(auto)* | Comma-separated `Host` headers permitted by DNS-rebinding protection behind a reverse proxy |
| `--allow-unauthenticated-local` | off | **Dev only:** disable API-key auth (refused unless `--host` is loopback: `127.0.0.1`, `localhost`, or `::1`) |

A lightweight `GET /healthz` endpoint is available without authentication for container/load-balancer readiness checks.

### 2. Connect a client

Create an API key (`qp_...`) in QuantumPatch (**Settings → API Keys**) and point your editor's Streamable HTTP MCP config at the server:

#### Claude Code / Codex / Cursor (`.mcp.json`)

```json
{
  "mcpServers": {
    "quantumpatch": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "X-API-Key": "qp_your_api_key_here"
      }
    }
  }
}
```

#### Google Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "quantumpatch": {
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "X-API-Key": "${QP_API_KEY}"
      },
      "variables": [
        {
          "name": "QP_API_KEY",
          "title": "QuantumPatch API Key",
          "description": "Organization API key (qp_...) created in QuantumPatch Settings."
        }
      ]
    }
  }
}
```

### Security behavior

- Every request to `/mcp` must present `X-API-Key: qp_...` or `Authorization: Bearer qp_...`.
- Keys are verified live against `GET {QP_BACKEND_URL}/api/orgs/current` (no stale cache, so revoked or expired keys are rejected immediately with `401`).
- Verification fails closed: missing/invalid/revoked/expired keys return `401`, and backend outages return `503`.
- Redirects are disabled (`follow_redirects=False`) so API keys are never forwarded to third-party hosts, and backend responses must confirm `actor.auth_method == "api_key"`.
- Always terminate TLS in front of `quantumpatch-mcp` (for example with Caddy or nginx) when exposing it beyond `localhost`.
