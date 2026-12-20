"""Tier 2a in the fix pipeline: a hybrid key-exchange fix is applied only when every precondition is met
(quantumpatch.yaml tier2.auto_pr included), verified like Tier 1, reverted if it fails, and otherwise kept as a
review diff that says what's missing."""

from __future__ import annotations

import importlib
import subprocess
from pathlib import Path

import pytest
from quantumpatch_engine import scan_repo_detailed
from quantumpatch_engine.scoring import is_finding_verified_fixed

from app import db

fix_graph = importlib.import_module("app.graphs.fix_graph")

GO = ('package srv\n\nimport "crypto/tls"\n\nvar Config = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n'
      '\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n}\n')
NGINX = "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"
KEY = ("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7m1RQFpS0f0ruu5o1EvG0HAUNy2l\n"
       "V1gELnQv3OiMhs8mZ9qXcqJxu5pjHC3RlOZ6c5y9e0y0kWh2CP3hnHGSuw==\n-----END PUBLIC KEY-----\n")


def commit(repo: Path) -> None:
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=repo, check=True)


async def scan(tmp_path: Path, policy: str = "") -> tuple[str, Path]:
    repo = tmp_path / "repo"
    (repo / "srv").mkdir(parents=True)
    (repo / "srv/go.mod").write_text("module example.com/srv\n\ngo 1.24\n")
    (repo / "srv/server.go").write_text(GO)
    (repo / "nginx.conf").write_text(NGINX)
    (repo / "certs").mkdir()
    (repo / "certs/service.pem").write_text(KEY)
    if policy:
        (repo / "quantumpatch.yaml").write_text(policy)
    commit(repo)
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    await db.update_scan(scan_id, repo_local_path=str(repo))
    res = scan_repo_detailed(repo, max_candidates=100, per_algorithm_cap=100)
    findings = [c.to_finding(scan_id).model_copy(update={"id": f"{scan_id[:6]}_{c.id}"})
                for c in res.candidates if not c.likely_noise]
    await db.save_findings(scan_id, findings)
    return scan_id, repo


async def after(scan_id: str) -> dict[str, object]:
    return {f.file_path: f for f in (await db.get_scan(scan_id)).findings}


def ver(f) -> dict:
    return f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()


async def test_classes_and_preconditions_are_stored(tmp_path: Path) -> None:
    scan_id, _ = await scan(tmp_path)
    found = await after(scan_id)
    go, key = found["srv/server.go"], found["certs/service.pem"]
    assert go.tier2_class == "config" and {p["id"] for p in go.tier2_preconditions} >= {"library", "policy"}
    assert key.tier2_class == "cross_boundary" and key.tier2_preconditions == []
    assert (await db.get_finding(go.id)).tier2_preconditions == go.tier2_preconditions


async def test_off_by_default_the_fix_is_a_review_diff_saying_whats_missing(tmp_path: Path) -> None:
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    go = (await after(scan_id))["srv/server.go"]
    assert "+\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}," in go.patch_diff
    v = ver(go)
    assert v["skipped"] and "tier2.auto_pr: true" in v["skip_reason"] and not v.get("tier2_auto")
    assert (repo / "srv/server.go").read_text() == GO                       # nothing written
    assert not is_finding_verified_fixed(go)


async def test_with_every_precondition_met_it_is_applied_and_verified(tmp_path: Path) -> None:
    scan_id, repo = await scan(tmp_path, "tier2:\n  auto_pr: true\n")
    await fix_graph.run_fix_pipeline(scan_id)
    found = await after(scan_id)
    go, nginx = found["srv/server.go"], found["nginx.conf"]
    assert "tls.X25519MLKEM768, tls.X25519, tls.CurveP256" in (repo / "srv/server.go").read_text()
    v = ver(go)
    assert v["tier2_auto"] and v["syntax_ok"] and v["rescan_clean"] and v["method"].startswith("codemod (Tier 2a)")
    assert is_finding_verified_fixed(go)
    # nginx: the server's OpenSSL version isn't known, so it stays a review diff
    assert ver(nginx)["skipped"] and "openssl version" in ver(nginx)["skip_reason"]
    assert (repo / "nginx.conf").read_text() == NGINX
    assert "X25519MLKEM768:X25519:prime256v1" in nginx.patch_diff


async def test_declaring_the_openssl_version_unlocks_nginx(tmp_path: Path) -> None:
    scan_id, repo = await scan(tmp_path, "tier2:\n  auto_pr: true\n  runtime:\n    openssl: '3.5'\n")
    await fix_graph.run_fix_pipeline(scan_id)
    nginx = (await after(scan_id))["nginx.conf"]
    assert "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" in (repo / "nginx.conf").read_text()
    assert is_finding_verified_fixed(nginx)


async def test_an_applied_tier_2a_fix_that_fails_verification_is_reverted(tmp_path: Path,
                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    scan_id, repo = await scan(tmp_path, "tier2:\n  auto_pr: true\n")
    monkeypatch.setattr(fix_graph, "hybrid_kex_fix",
                        lambda content, **_: content.replace("tls.X25519,", "tls.X25519MLKEM768 tls.X25519,"))
    await fix_graph.run_fix_pipeline(scan_id)
    go = (await after(scan_id))["srv/server.go"]
    assert ver(go)["reverted"] and not ver(go)["syntax_ok"] and not is_finding_verified_fixed(go)
    assert (repo / "srv/server.go").read_text() == GO


async def test_tier_2c_includes_key_material_in_the_findings_api(tmp_path: Path) -> None:
    from app.db.org_findings import FindingFilters, query_org_findings

    scan_id, _ = await scan(tmp_path)
    await db.update_scan(scan_id, status="done")
    org_id = (await db.get_scan_tenant_meta(scan_id))["org_id"]
    res = await query_org_findings(org_id, FindingFilters(tier=["tier_2c"]))
    assert [i["file_path"] for i in res["items"]] == ["certs/service.pem"]
    twoa = await query_org_findings(org_id, FindingFilters(tier=["tier_2a"]))
    assert sorted(i["file_path"] for i in twoa["items"]) == ["nginx.conf", "srv/server.go"]
    assert twoa["facets"]["tier"]["tier_2a"] == 2 and twoa["facets"]["tier"]["tier_2c"] == 1
