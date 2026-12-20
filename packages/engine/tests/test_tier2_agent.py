"""Tier 2b agent guardrails: what a model's proposed migration may and may not change."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from quantumpatch_engine import analyze_protocols
from quantumpatch_engine.tier2_agent import (
    apply_files,
    check_patch,
    gather_context,
    parse_reply,
    read_files,
    restore_files,
    still_accepts_both,
    user_prompt,
)
from tests.test_tier2_in_repo import JWK, SIGN, VERIFY, VERIFY_TEST, soft_serve_like

GOOD_CODE = VERIFY.replace('import (\n\t"errors"\n', 'import (\n\t"crypto/mldsa"\n\t"errors"\n') + \
    "\nfunc verifyPQ(pk *mldsa.PublicKey, m, s []byte) error { return mldsa.Verify(pk, m, s, nil) }\n"
GOOD_TEST = VERIFY_TEST.replace('import "testing"', 'import (\n\t"crypto/mldsa"\n\t"testing"\n)') + \
    "\nfunc TestPQ(t *testing.T) { _, _ = mldsa.GenerateKey(mldsa.MLDSA65()) }\n"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return soft_serve_like(tmp_path)


def protocol(root: Path):
    return analyze_protocols(root).protocols["jwt:EdDSA"]


def test_an_accept_both_change_with_tests_passes(root: Path) -> None:
    assert check_patch(root, {"pkg/web/auth.go": GOOD_CODE, "pkg/web/auth_test.go": GOOD_TEST}, protocol(root)) == []


@pytest.mark.parametrize(("files", "problem"), [
    ({"../evil.go": "package x"}, "not a plain path"),
    ({"/etc/x.go": "package x"}, "not a plain path"),
    ({"pkg/./web/a.go": "package x"}, "not a plain path"),
    ({"pkg//web/a.go": "package x"}, "not a plain path"),
    ({"go.mod": "module x"}, "only Go files"),
    ({".github/workflows/ci.go": "package x"}, "vendor, CI"),
    ({"pkg/web/auth.go": GOOD_CODE.replace('"crypto/mldsa"', '"crypto/mldsa"\n\t"github.com/cloudflare/circl/sign"')},
     "a new dependency"),
    ({"pkg/web/auth.go": GOOD_CODE.replace('"crypto/mldsa"', '"crypto/mldsa"\n\t"os/exec"')}, "os/exec"),
    ({"pkg/web/auth.go": GOOD_CODE, "pkg/web/auth_test.go": GOOD_TEST.replace("TestParse", "TestRenamed")},
     "removes existing tests TestParse"),
    ({"pkg/web/auth.go": VERIFY, "pkg/web/auth_test.go": GOOD_TEST}, "no ML-DSA verification"),
    ({"pkg/web/auth.go": GOOD_CODE}, "no tests exercise ML-DSA"),
    ({}, "no files changed"),
])
def test_guardrails_reject(root: Path, files: dict[str, str], problem: str) -> None:
    assert any(problem in p for p in check_patch(root, files, protocol(root))), check_patch(root, files, protocol(root))


def test_existing_dependencies_and_own_packages_are_allowed(root: Path) -> None:
    code = GOOD_CODE.replace('"crypto/mldsa"', '"crypto/mldsa"\n\t"example.com/app/pkg/jwk"')
    assert check_patch(root, {"pkg/web/auth.go": code, "pkg/web/auth_test.go": GOOD_TEST}, protocol(root)) == []
    (root / "go.mod").write_text("module example.com/app\n\ngo 1.27\n\nrequire github.com/golang-jwt/jwt/v5 v5.2.1\n")
    code2 = GOOD_CODE.replace('"crypto/mldsa"', '"crypto/mldsa"\n\t"github.com/golang-jwt/jwt/v5/request"')
    assert check_patch(root, {"pkg/web/auth.go": code2, "pkg/web/auth_test.go": GOOD_TEST}, protocol(root)) == []


def test_too_many_files(root: Path) -> None:
    files = {f"pkg/web/f{i}.go": "package web\n" for i in range(3)}
    assert any("at most 2" in p for p in check_patch(root, files, protocol(root), max_files=2))


def test_symlinks_are_refused(root: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.go"
    outside.write_text("package x\n")
    os.symlink(outside, root / "pkg/web/link.go")
    assert any("not a plain path" in p or "symlink" in p
               for p in check_patch(root, {"pkg/web/link.go": GOOD_CODE}, protocol(root)))
    assert "pkg/web/link.go" not in read_files(root, ["pkg/web/link.go"], {}) or \
        read_files(root, ["pkg/web/link.go"], {})["pkg/web/link.go"] == "(no such file)"


def test_old_signing_and_verifying_must_survive(root: Path) -> None:
    assert still_accepts_both(root, "jwt:EdDSA") == []
    before = apply_files(root, {"pkg/cmd/jwt.go": SIGN.replace("jwt.NewWithClaims(jwk.SigningMethod, claims)",
                                                               "pqToken(claims)")})
    assert "signing code is gone" in still_accepts_both(root, "jwt:EdDSA")[0]
    restore_files(root, before)
    before = apply_files(root, {"pkg/web/auth.go": "package web\n", "pkg/web/new.go": "package web\n"})
    assert "verification is gone" in still_accepts_both(root, "jwt:EdDSA")[0]
    restore_files(root, before)
    assert not (root / "pkg/web/new.go").exists() and (root / "pkg/web/auth.go").read_text() == VERIFY


def test_context_reads_and_prompt(root: Path) -> None:
    ctx = gather_context(root, protocol(root), analyze_protocols(root))
    assert set(ctx) == {"go.mod", "pkg/jwk/jwk.go", "pkg/cmd/jwt.go", "pkg/web/auth.go", "pkg/web/auth_test.go"}
    extra = read_files(root, ["pkg/jwk/jwk.go", "../x", "/etc/passwd", "missing.go"], {"go.mod": ""})
    assert extra == {"pkg/jwk/jwk.go": JWK, "missing.go": "(no such file)"}
    prompt = user_prompt(protocol(root), ctx, errors="go-build failed", previous={"a.go": "x"}, listing=["a.go"])
    assert '<untrusted source="pkg/web/auth.go">' in prompt and "package crypto/mldsa (Go 1.27+" in prompt
    assert "go-build failed" in prompt and "previous attempt" in prompt


def test_parse_reply() -> None:
    final = {"summary": "s", "switch": {"name": "PQ_JWT", "default": "off"}, "rollout": ["a"],
             "files": [{"path": "a.go", "content": "package a"}]}
    r = parse_reply("Here you go:\n```json\n" + json.dumps(final) + "\n```")
    assert r and r.files == {"a.go": "package a"} and r.switch["name"] == "PQ_JWT" and r.rollout == ["a"]
    assert parse_reply('{"read": ["x.go"]}').read == ["x.go"]
    assert parse_reply("no json") is None
    assert parse_reply('{"files": [{"path": 1}]}') is None
    assert parse_reply("[1, 2]") is None


def test_links_inside_the_repo_and_linked_folders_are_refused(root: Path, tmp_path: Path) -> None:
    os.symlink(root / "pkg/web/auth.go", root / "pkg/web/alias.go")            # a second name for another file
    assert any("symlink" in p for p in check_patch(root, {"pkg/web/alias.go": GOOD_CODE}, protocol(root)))
    assert read_files(root, ["pkg/web/alias.go"], {}) == {"pkg/web/alias.go": "(no such file)"}
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere/x.go").write_text("package x\n")
    os.symlink(tmp_path / "elsewhere", root / "pkg/linked")                    # a folder leading outside
    assert any("not a plain path" in p for p in check_patch(root, {"pkg/linked/x.go": GOOD_CODE}, protocol(root)))
    assert read_files(root, ["pkg/linked/x.go"], {}) == {}


@pytest.mark.parametrize("path", ["config.yaml", "README.md", "Makefile", "pkg/web/auth.go.orig"])
def test_only_go_files(root: Path, path: str) -> None:
    assert any("only Go files" in p for p in check_patch(root, {path: "x"}, protocol(root)))
