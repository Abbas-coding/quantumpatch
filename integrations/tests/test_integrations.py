"""Validation tests for GitHub Action and GitLab CI integration templates."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
INTEGRATIONS_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML = INTEGRATIONS_ROOT / "github-action" / "action.yml"
ACTION_README = INTEGRATIONS_ROOT / "github-action" / "README.md"
GITLAB_YML = INTEGRATIONS_ROOT / "gitlab-ci" / "quantumpatch.gitlab-ci.yml"
GITLAB_README = INTEGRATIONS_ROOT / "gitlab-ci" / "README.md"
SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
DOCKER_DIGEST_RE = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}(\s+AS\s+\S+)?$", re.IGNORECASE)


def test_github_action_manifest_and_policy_inputs() -> None:
    data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    assert data["runs"]["using"] == "composite"
    inputs = data["inputs"]
    outputs = data["outputs"]

    # Required policy-gate inputs must exist
    for expected in (
        "path",
        "diff",
        "config",
        "compliance-profile",
        "shelf-life",
        "min-readiness-score",
        "fail-on-tier1",
        "fail-on-severity",
        "fail-on-wave",
        "include-noise",
        "sarif-file",
        "cbom-file",
        "upload-sarif",
        "comment-pr",
        "python-version",
    ):
        assert expected in inputs, f"Missing action input: {expected}"

    # Profile and shelf-life must default to empty so quantumpatch.yaml isn't silently overridden
    assert inputs["compliance-profile"]["default"] == ""
    assert inputs["shelf-life"]["default"] == ""

    for expected_out in (
        "readiness-score",
        "findings-count",
        "tier1-count",
        "tier2-count",
        "noise-hidden-count",
        "sarif-file",
        "cbom-file",
        "gate-passed",
    ):
        assert expected_out in outputs, f"Missing action output: {expected_out}"

    # Scan step must pass inputs via env (no raw ${{ inputs.* }} shell interpolation) and run a single scan
    scan_step = next(s for s in data["runs"]["steps"] if s.get("id") == "scan")
    run_script = scan_step["run"]
    assert "${{ inputs." not in run_script, "Use env: variables instead of raw ${{ inputs.* }} in bash run scripts"
    assert "--cbom-file-noop" not in run_script
    assert run_script.count("quantumpatch scan ") == 1
    assert "--metrics-out" in run_script
    assert "--fail-on-severity" in run_script
    assert "--fail-on-wave" in run_script


def test_github_action_readme_documents_every_input_and_output() -> None:
    data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    readme = ACTION_README.read_text(encoding="utf-8")
    for name in data["inputs"]:
        assert f"`{name}`" in readme, f"Input '{name}' not documented in github-action/README.md"
    for name in data["outputs"]:
        assert f"`{name}`" in readme, f"Output '{name}' not documented in github-action/README.md"
    assert "v1" in readme


def test_gitlab_ci_template_and_readme() -> None:
    data = yaml.safe_load(GITLAB_YML.read_text(encoding="utf-8"))
    job = data["quantumpatch_pqc_scan"]
    variables = job["variables"]

    for expected_var in (
        "QP_REF",
        "QP_PATH",
        "QP_DIFF",
        "QP_CONFIG",
        "QP_PROFILE",
        "QP_SHELF_LIFE",
        "QP_MIN_SCORE",
        "QP_FAIL_ON_TIER1",
        "QP_FAIL_ON_SEVERITY",
        "QP_FAIL_ON_WAVE",
        "QP_INCLUDE_NOISE",
        "QP_SARIF_FILE",
        "QP_CBOM_FILE",
        "QP_METRICS_FILE",
    ):
        assert expected_var in variables, f"Missing GitLab CI variable: {expected_var}"

    script_text = "\n".join(job["script"])
    assert "--fail-on-severity" in script_text
    assert "--fail-on-wave" in script_text
    assert "--metrics-out" in script_text
    assert job["artifacts"]["when"] == "always"

    readme = GITLAB_README.read_text(encoding="utf-8")
    for var_name in variables:
        if var_name.startswith("QP_"):
            assert f"`{var_name}`" in readme, f"Variable '{var_name}' not documented in gitlab-ci/README.md"


def _iter_action_uses(data: dict) -> list[str]:
    found: list[str] = []
    if "jobs" in data and isinstance(data["jobs"], dict):
        for job in data["jobs"].values():
            for step in job.get("steps") or []:
                if isinstance(step, dict) and "uses" in step:
                    found.append(str(step["uses"]))
    runs = data.get("runs")
    if isinstance(runs, dict):
        for step in runs.get("steps") or []:
            if isinstance(step, dict) and "uses" in step:
                found.append(str(step["uses"]))
    return found


def test_workflows_and_action_pin_all_actions_by_sha_and_set_permissions() -> None:
    workflows_dir = REPO_ROOT / ".github" / "workflows"
    workflow_files = sorted(workflows_dir.glob("*.yml"))
    assert workflow_files, "Expected at least one GitHub Actions workflow"

    for wf in workflow_files:
        data = yaml.safe_load(wf.read_text(encoding="utf-8"))
        perms = data.get("permissions")
        assert isinstance(perms, dict) and perms.get("contents") == "read", (
            f"{wf.name} must declare least-privilege top-level permissions: contents: read"
        )
        for ref in _iter_action_uses(data):
            if ref.startswith("./"):
                continue
            assert SHA_PIN_RE.match(ref), f"{wf.name} uses unpinned action reference: {ref}"

    action_data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    for ref in _iter_action_uses(action_data):
        if ref.startswith("./"):
            continue
        assert SHA_PIN_RE.match(ref), f"action.yml uses unpinned action reference: {ref}"


def test_action_has_no_unpublished_pypi_fallback() -> None:
    action_text = ACTION_YML.read_text(encoding="utf-8")
    assert 'pip install --quiet "quantumpatch-cli' not in action_text
    assert "pip install quantumpatch-cli" not in action_text


def test_security_workflow_and_supporting_configs_present() -> None:
    sec_yml = REPO_ROOT / ".github" / "workflows" / "security.yml"
    data = yaml.safe_load(sec_yml.read_text(encoding="utf-8"))
    jobs = data["jobs"]
    for required_job in ("codeql", "dependency-audit", "secret-scan", "container-scan"):
        assert required_job in jobs

    # Secret scan must scan full history and verify binary checksum
    secret_steps = jobs["secret-scan"]["steps"]
    checkout = next(s for s in secret_steps if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0
    scan_run = "\n".join(s.get("run", "") for s in secret_steps)
    assert "sha256sum -c" in scan_run
    assert "gitleaks git" in scan_run

    # Container scan starts report-only (exit-code: "0")
    trivy_steps = [s for s in jobs["container-scan"]["steps"] if "trivy-action@" in str(s.get("uses", ""))]
    assert len(trivy_steps) == 2
    assert all(str(s["with"]["exit-code"]) == "0" for s in trivy_steps)

    assert (REPO_ROOT / ".gitleaks.toml").is_file()
    assert (REPO_ROOT / ".github" / "pip-audit-ignore.txt").is_file()


def test_dockerfiles_pin_base_images_by_digest() -> None:
    for rel in ("backend/Dockerfile", "frontend/Dockerfile"):
        path = REPO_ROOT / rel
        from_lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip().upper().startswith("FROM ")]
        assert from_lines, f"No FROM instructions found in {rel}"
        for line in from_lines:
            assert DOCKER_DIGEST_RE.match(line), f"{rel} has unpinned base image: {line}"
