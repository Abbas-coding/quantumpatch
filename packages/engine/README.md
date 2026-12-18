# QuantumPatch Engine

Pure Python Post-Quantum Cryptography (PQC) analysis library powering the QuantumPatch CLI, GitHub Action, MCP server, and SaaS API.

Licensed under **Apache-2.0** (see [LICENSE](LICENSE)).

## Public API

Import from `quantumpatch_engine` only. Everything in its `__all__` is the public API that the
CLI, the MCP server and the agent plugins build on. Submodules (`quantumpatch_engine.scanner.engine`,
`quantumpatch_engine.llm`, …) are internal and can change in any release.

```python
from pathlib import Path
from quantumpatch_engine import detect_language, scan_text

language = detect_language(Path("app.py"))          # "python", or None for files the engine skips
for hit in scan_text("app.py", source, language, include_mentions=False):
    print(hit.line_start, hit.algorithm, hit.fix_tier, hit.recommended_target)
```

| Area | Names |
|---|---|
| Scanning | `scan_text`, `scan_repo`, `scan_repo_detailed`, `scan_git_diff`, `get_git_diff_changed_lines`, `detect_language`, `audit_repo_dependencies`, `validate_github_repo_url`, `Candidate`, `ScanResult`, `ALGOS` |
| Results and reports | `Finding`, `FixTier`, `Severity`, `ScanStatus`, `ScanDetail`, `ScanMetrics`, `compute_readiness_score`, `rescore_findings`, `build_cbom`, `generate_cbom`, `build_sarif`, `build_executive_report`, `CRYPTO_TARGET_MATRIX` |
| Fixes and verification | `apply_deterministic_tier1_fix`, `verify_file`, `verify_patch`, `make_unified_diff`, `safe_resolve_path` |
| Policy | `PolicyConfig`, `load_policy`, `apply_policy`, `evaluate_gates`, `render_starter_policy_yaml` (+ `PolicyGates`, `PolicyGateResult`, `PolicySuppression`) |
| TLS | `probe_tls`, `probe_tls_sync`, `TLSProbeError` |

**A scanner hit (`Candidate`)** has, among others: `file_path` (relative, `/`-separated),
`line_start`/`line_end`, `language`, `algorithm`, `detector` (`"ast"`, `"regex"` or
`"mention"`: a low-confidence keyword in a comment or name), `in_comment`, `in_test_file`,
`likely_noise`, `confidence`, `fix_tier`, `recommended_target`, `standard_ref` and `severity`.

`likely_noise` is true for hits in a comment (including `/* */` blocks and docstrings), in a test
file, or that only mention an algorithm's name. Hide these by default: in the benchmark every one
of them was noise. They stay in the results so a full inventory can still include them, and they
rank after all other hits.
`Candidate.to_finding(scan_id)` turns it into a `Finding`, the stored and reported form.

**Rules for changing it** (enforced by `tests/test_public_api.py`):
- Adding names or fields is always fine.
- Removing or renaming a public name or a `Candidate`/`Finding` field breaks other packages:
  keep the old one working, or agree the change with whoever maintains the CLI, MCP and plugins.
- `import quantumpatch_engine` must stay light (no LLM libraries), because hooks and the CLI
  import it on every run.
