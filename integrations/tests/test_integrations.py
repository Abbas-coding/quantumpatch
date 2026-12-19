"""Validation tests for GitHub Action and GitLab CI integration templates."""

from __future__ import annotations

from pathlib import Path

import yaml

INTEGRATIONS_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML = INTEGRATIONS_ROOT / "github-action" / "action.yml"
ACTION_README = INTEGRATIONS_ROOT / "github-action" / "README.md"
GITLAB_YML = INTEGRATIONS_ROOT / "gitlab-ci" / "quantumpatch.gitlab-ci.yml"
GITLAB_README = INTEGRATIONS_ROOT / "gitlab-ci" / "README.md"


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
