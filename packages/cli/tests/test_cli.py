"""Tests for the quantumpatch CLI commands (scan, fix, cbom, deps, tls-probe, init)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from click.testing import CliRunner

from quantumpatch_cli.main import cli


def _make_sample_repo(root: Path) -> None:
    (root / "auth.py").write_text(
        "import hashlib\n\ndef token_digest(v: bytes) -> str:\n    return hashlib.md5(v).hexdigest()\n",
        encoding="utf-8",
    )
    (root / "asym.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("cryptography==42.0.0\npyjwt==2.8.0\n", encoding="utf-8")


def test_cli_init_scan_formats_and_policy_gates(tmp_path: Path) -> None:
    _make_sample_repo(tmp_path)
    runner = CliRunner()

    r_init = runner.invoke(cli, ["init", str(tmp_path)])
    assert r_init.exit_code == 0, r_init.output
    assert (tmp_path / "quantumpatch.yaml").is_file()

    sarif_file = tmp_path / "out.sarif"
    cbom_file = tmp_path / "out.cbom.json"
    md_file = tmp_path / "summary.md"

    r_sarif = runner.invoke(
        cli,
        [
            "scan",
            str(tmp_path),
            "--format",
            "sarif",
            "--out",
            str(sarif_file),
            "--cbom-out",
            str(cbom_file),
            "--markdown-summary",
            str(md_file),
            "--min-score",
            "0",
        ],
    )
    assert r_sarif.exit_code == 0, r_sarif.output
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    cbom = json.loads(cbom_file.read_text(encoding="utf-8"))
    summary_md = md_file.read_text(encoding="utf-8")
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 2
    assert cbom["specVersion"] == "1.6"
    assert "<!-- quantumpatch-pr-summary -->" in summary_md

    r_json = runner.invoke(cli, ["scan", str(tmp_path), "--format", "json", "--min-score", "0"])
    assert r_json.exit_code == 0, r_json.output
    data = json.loads(r_json.output)
    assert data["confirmed_count"] >= 2
    assert data["tier1_count"] >= 1
    assert data["tier2_count"] >= 1

    # Gate failure: --fail-on-tier1 must exit 1
    r_fail = runner.invoke(cli, ["scan", str(tmp_path), "--fail-on-tier1"])
    assert r_fail.exit_code == 1


def test_cli_scan_diff_mode(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)
    f = tmp_path / "old.py"
    f.write_text("import hashlib\nx = hashlib.sha1(b'x').hexdigest()\n", encoding="utf-8")
    subprocess.run(["git", "add", "old.py"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    f.write_text(
        "import hashlib\nx = hashlib.sha1(b'x').hexdigest()\n\ny = hashlib.md5(b'y').hexdigest()\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(cli, ["scan", str(tmp_path), "--diff", "HEAD", "--format", "json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    algos = [item["algorithm"] for item in payload["findings"]]
    assert algos == ["MD5"]


def test_cli_fix_cbom_deps_and_tls_probe(tmp_path: Path, monkeypatch) -> None:
    _make_sample_repo(tmp_path)
    runner = CliRunner()

    # Dry run does not mutate disk
    r_dry = runner.invoke(cli, ["fix", str(tmp_path), "--tier1", "--verify", "--dry-run", "--json"])
    assert r_dry.exit_code == 0, r_dry.output
    assert "hashlib.md5" in (tmp_path / "auth.py").read_text(encoding="utf-8")

    # Live verified fix updates Tier-1 (auth.py) and never touches Tier-2 (asym.py)
    asym_before = (tmp_path / "asym.py").read_text(encoding="utf-8")
    r_fix = runner.invoke(cli, ["fix", str(tmp_path), "--tier1", "--verify", "--json"])
    assert r_fix.exit_code == 0, r_fix.output
    fix_data = json.loads(r_fix.output)
    assert fix_data["after_score"] > fix_data["before_score"]
    assert "hashlib.sha256" in (tmp_path / "auth.py").read_text(encoding="utf-8")
    assert (tmp_path / "asym.py").read_text(encoding="utf-8") == asym_before

    cbom_out = tmp_path / "validated-cbom.json"
    r_cbom = runner.invoke(cli, ["cbom", str(tmp_path), "--validate", "--out", str(cbom_out)])
    assert r_cbom.exit_code == 0, r_cbom.output
    assert json.loads(cbom_out.read_text(encoding="utf-8"))["specVersion"] == "1.6"

    r_deps = runner.invoke(cli, ["deps", str(tmp_path), "--json"])
    assert r_deps.exit_code == 0, r_deps.output
    deps_data = json.loads(r_deps.output)
    assert deps_data["total_crypto_deps"] == 2

    monkeypatch.setattr(
        "quantumpatch_cli.main.probe_tls_sync",
        lambda domain, port=443: {
            "domain": domain,
            "port": port,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "cert_algo": "ECDSA P-256",
            "pqc_hybrid_supported": False,
            "negotiated_group": "x25519",
            "raw_json": {
                "legacy_versions": {"TLSv1.0": False, "TLSv1.1": False},
                "verdict": "TLS 1.3 classical",
            },
        },
    )
    r_tls_ok = runner.invoke(cli, ["tls-probe", "example.com", "--no-legacy", "--json"])
    assert r_tls_ok.exit_code == 0, r_tls_ok.output
    r_tls_req = runner.invoke(cli, ["tls-probe", "example.com", "--require-pqc"])
    assert r_tls_req.exit_code == 1
