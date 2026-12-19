"""Tests for quantumpatch.yaml policy engine, git diff scanning, and Tier-1 codemods."""

from __future__ import annotations

import subprocess
from datetime import date
from pathlib import Path

from quantumpatch_engine import (
    PolicyConfig,
    apply_deterministic_tier1_fix,
    apply_policy,
    evaluate_gates,
    load_policy,
    scan_git_diff,
)
from quantumpatch_engine.schemas import Finding, FixTier, Severity


def _run_git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def test_policy_yaml_ignore_suppressions_expiry_and_gates(tmp_path: Path) -> None:
    (tmp_path / "quantumpatch.yaml").write_text(
        """
compliance_profile: CNSA_2_0
data_shelf_life_years: 10
ignore_paths:
  - "tests/**"
path_shelf_life:
  "billing/**": 20
gates:
  min_readiness_score: 70
  fail_on_new_tier1: true
  block_algorithms:
    - DES
suppressions:
  - file_path: "legacy/cache.py"
    algorithm: "MD5"
    reason: "Non-crypto cache key"
    expires: "2027-01-01"
  - file_path: "auth/old.py"
    algorithm: "SHA-1"
    reason: "Expired waiver"
    expires: "2020-01-01"
""".strip(),
        encoding="utf-8",
    )

    policy = load_policy(tmp_path)
    assert isinstance(policy, PolicyConfig)
    assert policy.compliance_profile == "CNSA_2_0"

    findings = [
        Finding(
            id="f_test",
            scan_id="s1",
            file_path="tests/test_crypto.py",
            line_start=4,
            line_end=4,
            language="python",
            algorithm="MD5",
            fix_tier=FixTier.TIER_1_AUTO,
        ),
        Finding(
            id="f_sup",
            scan_id="s1",
            file_path="legacy/cache.py",
            line_start=8,
            line_end=8,
            language="python",
            algorithm="MD5",
            fix_tier=FixTier.TIER_1_AUTO,
        ),
        Finding(
            id="f_expired",
            scan_id="s1",
            file_path="auth/old.py",
            line_start=12,
            line_end=12,
            language="python",
            algorithm="SHA-1",
            fix_tier=FixTier.TIER_1_AUTO,
            base_urgency_score=5.0,
            urgency_score=5.0,
        ),
        Finding(
            id="f_billing",
            scan_id="s1",
            file_path="billing/pay.py",
            line_start=20,
            line_end=20,
            language="python",
            algorithm="DES",
            fix_tier=FixTier.TIER_1_AUTO,
            base_urgency_score=5.0,
            urgency_score=5.0,
        ),
    ]

    active, suppressed = apply_policy(findings, policy, today=date(2026, 12, 11))
    # tests/** was dropped, legacy/cache.py MD5 was suppressed, expired SHA-1 and billing DES remain active
    assert [f.id for f in suppressed] == ["f_sup"]
    assert {f.id for f in active} == {"f_expired", "f_billing"}

    by_id = {f.id: f for f in active}
    # billing/** gets 20-year shelf-life boost so higher urgency than auth/old.py (default 10y)
    assert by_id["f_billing"].urgency_score > by_id["f_expired"].urgency_score

    gate = evaluate_gates(active, readiness_score=40.0, policy=policy, is_diff_mode=True, suppressed_count=len(suppressed))
    assert gate.passed is False
    assert gate.suppressed_count == 1
    assert any("min_readiness_score" in v for v in gate.violations)
    assert any("fail_on_new_tier1" in v for v in gate.violations)
    assert any("DES" in v for v in gate.violations)


def test_scan_git_diff_only_flags_changed_lines(tmp_path: Path) -> None:
    _run_git(tmp_path, "init")
    _run_git(tmp_path, "config", "user.email", "test@example.com")
    _run_git(tmp_path, "config", "user.name", "Test")

    existing = tmp_path / "existing.py"
    existing.write_text("import hashlib\n\ndef legacy():\n    return hashlib.sha1(b'x').hexdigest()\n", encoding="utf-8")
    _run_git(tmp_path, "add", "existing.py")
    _run_git(tmp_path, "commit", "-m", "initial")

    # Add a new MD5 call in modified file + new untracked file while leaving SHA-1 untouched
    existing.write_text(
        "import hashlib\n\ndef legacy():\n    return hashlib.sha1(b'x').hexdigest()\n\n"
        "def new_digest(v: bytes) -> str:\n    return hashlib.md5(v).hexdigest()\n",
        encoding="utf-8",
    )

    res = scan_git_diff(tmp_path, diff_ref="HEAD")
    algos = [c.algorithm for c in res.candidates]
    assert "MD5" in algos
    assert "SHA-1" not in algos


def test_deterministic_tier1_codemods() -> None:
    py_src = "import hashlib\nh = hashlib.md5(b'abc').hexdigest()\n"
    assert "hashlib.sha256" in apply_deterministic_tier1_fix(py_src, "MD5")

    js_src = "const h = crypto.createHash('sha1').update('a').digest('hex');\n"
    assert "createHash('sha256')" in apply_deterministic_tier1_fix(js_src, "SHA-1")

    tls_src = "const opts = { maxVersion: 'TLSv1.2' };\n"
    assert "maxVersion: 'TLSv1.3'" in apply_deterministic_tier1_fix(tls_src, "TLS-1.2")
