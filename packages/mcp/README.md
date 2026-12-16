# QuantumPatch MCP Server (`quantumpatch-mcp`)

Official Model Context Protocol (`mcp` SDK) server for Cursor, Claude Code, Windsurf, and VS Code Copilot.

## Tools
- `scan_workspace` — Full uncapped repository PQC scan + `quantumpatch.yaml` policy evaluation & readiness score.
- `scan_file` — Path-jailed single-file PQC check while editing code.
- `scan_git_diff` — Fast incremental scan of changed lines (`HEAD` or `origin/main...HEAD`).
- `suggest_and_verify_fix` — Verifies Tier-1 patches (`py_compile` / `node --check` + crypto re-scan) and enforces Tier-2 review-only guardrails.
- `generate_cbom` — Builds CycloneDX 1.6 Cryptographic Bill of Materials JSON.
- `audit_crypto_dependencies` — Audits manifests/lockfiles for PQC readiness.
- `probe_tls_endpoint` — Live TLS 1.3 `X25519MLKEM768` + legacy protocol + DER certificate probe.

## Client Config (Claude Code / Cursor / Windsurf / VS Code)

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
