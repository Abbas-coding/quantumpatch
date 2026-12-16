"""Pure Post-Quantum Cryptography scanning, scoring, policy, CBOM, SARIF, TLS probe, and verification engine."""

from quantumpatch_engine.cbom import build_cbom, generate_cbom
from quantumpatch_engine.codemod import apply_deterministic_tier1_fix
from quantumpatch_engine.diff_scan import get_git_diff_changed_lines, scan_git_diff
from quantumpatch_engine.policy import (
    PolicyConfig,
    PolicyGateResult,
    PolicyGates,
    PolicySuppression,
    apply_policy,
    evaluate_gates,
    load_policy,
    render_starter_policy_yaml,
)
from quantumpatch_engine.report import build_executive_report
from quantumpatch_engine.sarif import build_sarif
from quantumpatch_engine.scanner import (
    audit_repo_dependencies,
    scan_repo,
    scan_repo_detailed,
    scan_text,
    validate_github_repo_url,
)
from quantumpatch_engine.scoring import compute_readiness_score, rescore_findings
from quantumpatch_engine.tls import probe_tls, probe_tls_sync
from quantumpatch_engine.verifier import verify_file, verify_patch

__version__ = "0.1.0"

__all__ = [
    "PolicyConfig",
    "PolicyGateResult",
    "PolicyGates",
    "PolicySuppression",
    "__version__",
    "apply_deterministic_tier1_fix",
    "apply_policy",
    "audit_repo_dependencies",
    "build_cbom",
    "build_executive_report",
    "build_sarif",
    "compute_readiness_score",
    "evaluate_gates",
    "generate_cbom",
    "get_git_diff_changed_lines",
    "load_policy",
    "probe_tls",
    "probe_tls_sync",
    "render_starter_policy_yaml",
    "rescore_findings",
    "scan_git_diff",
    "scan_repo",
    "scan_repo_detailed",
    "scan_text",
    "validate_github_repo_url",
    "verify_file",
    "verify_patch",
]
