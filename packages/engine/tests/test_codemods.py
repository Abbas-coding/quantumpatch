"""Deterministic codemods: rewrite only the finding's line, only when safe, and check the result."""

from __future__ import annotations

import pytest

from quantumpatch_engine import scan_text
from quantumpatch_engine.codemod import apply_deterministic_tier1_fix, codemod_fix


def fix(source: str, path: str, algorithm: str, line: int, **kw):
    return codemod_fix(source, algorithm=algorithm, language=None, line_start=line, file_path=path, **kw)


@pytest.mark.parametrize("path, source, algorithm, expected", [
    ("a.py", "import hashlib\nh = hashlib.md5(data).hexdigest()\n", "MD5", "h = hashlib.sha256(data).hexdigest()"),
    ("a.py", "import hashlib\nh = hashlib.new('sha1', data)\n", "SHA-1", "h = hashlib.new('sha256', data)"),
    ("a.py", "import hmac, hashlib\nh = hashlib.sha1(data)\n", "SHA-1", "h = hashlib.sha256(data)"),
    ("a.js", "const h = crypto.createHash('md5').update(buf).digest('hex')",
     "MD5", "const h = crypto.createHash('sha256').update(buf).digest('hex')"),
    ("a.ts", 'const h = CryptoJS.SHA1(body).toString()', "SHA-1", "const h = CryptoJS.SHA256(body).toString()"),
    ("A.java", 'MessageDigest md = MessageDigest.getInstance("MD5");', "MD5",
     'MessageDigest md = MessageDigest.getInstance("SHA-256");'),
    ("A.java", "String h = DigestUtils.sha1Hex(body);", "SHA-1", "String h = DigestUtils.sha256Hex(body);"),
    ("A.cs", "using var h = MD5.Create();", "MD5", "using var h = SHA256.Create();"),
    ("a.php", "<?php\n$h = md5($body);\n", "MD5", "$h = hash('sha256', $body);"),
    ("a.rb", "h = Digest::SHA1.hexdigest(body)", "SHA-1", "h = Digest::SHA256.hexdigest(body)"),
    ("nginx.conf", "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n", "TLS-Legacy",
     "  ssl_protocols TLSv1.2 TLSv1.3;"),
    ("a.js", "tls.createServer({ minVersion: 'TLSv1' })", "TLS-Legacy", "tls.createServer({ minVersion: 'TLSv1.2' })"),
    ("a.js", "https.request({ secureProtocol: 'TLSv1_method' })", "TLS-Legacy",
     "https.request({ minVersion: 'TLSv1.2' })"),
    ("a.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS10}", "TLS-Legacy",
     "cfg := &tls.Config{MinVersion: tls.VersionTLS12}"),
    ("a.js", "const o = { maxVersion: 'TLSv1.2' }", "TLS-1.2", "const o = { maxVersion: 'TLSv1.3' }"),
    ("A.java", "Random rng = new Random();", "Weak-PRNG", "Random rng = new java.security.SecureRandom();"),
])
def test_safe_rewrites(path: str, source: str, algorithm: str, expected: str) -> None:
    line = next(c.line_start for c in scan_text(path, source + "\n", include_mentions=False) if c.algorithm == algorithm)
    result = fix(source + "\n", path, algorithm, line)
    assert result.applied, result.reason
    assert expected in result.content.splitlines()
    assert result.rule and result.summary


def test_only_the_finding_s_line_changes() -> None:
    src = "import hashlib\n# hashlib.md5 is legacy\na = hashlib.md5(x)\nb = hashlib.md5(y)\n"
    result = fix(src, "a.py", "MD5", 3)
    assert result.content == "import hashlib\n# hashlib.md5 is legacy\na = hashlib.sha256(x)\nb = hashlib.md5(y)\n"


def test_identical_lines_and_moved_code_are_found_by_fingerprint() -> None:
    src = "import hashlib\na = hashlib.md5(x)\na = hashlib.md5(x)\n"
    second = [c for c in scan_text("a.py", src) if c.algorithm == "MD5"][1]
    moved = "# header\n" + src  # the file changed since the scan: line numbers are off by one
    result = fix(moved, "a.py", "MD5", second.line_start, fingerprint=second.fingerprint)
    assert result.applied
    assert result.content.splitlines()[2:] == ["a = hashlib.md5(x)", "a = hashlib.sha256(x)"]


def test_python_random_gets_secrets_and_the_import_goes_in_the_right_place() -> None:
    src = ('"""Tokens."""\nfrom __future__ import annotations\n\nimport random\n\n'
           "def make():\n    token = random.choice('abc')\n    return token\n")
    result = fix(src, "a.py", "Weak-PRNG", 7)
    assert result.applied, result.reason
    assert result.content.splitlines()[:4] == ['"""Tokens."""', "from __future__ import annotations",
                                                "import secrets", ""]
    assert "    token = secrets.SystemRandom().choice('abc')" in result.content
    again = fix(result.content.replace("secrets.SystemRandom().choice", "random.choice"), "a.py", "Weak-PRNG", 8)
    assert again.content.count("import secrets") == 1  # not added twice


@pytest.mark.parametrize("path, source, algorithm, reason", [
    ("a.py", "import hashlib\npw = request.form['password']\nh = hashlib.md5(pw.encode())\n", "MD5", "password"),
    ("a.js", "res.setHeader('Content-MD5', crypto.createHash('md5').update(b).digest('base64'))", "MD5", "expects MD5"),
    ("a.mjs", "const h = crypto.createHash('md5').update(c).digest('hex')\nawait fs.writeFile(`${p}.md5`, h)",
     "MD5", "expects MD5"),
    ("a.go", "import \"crypto/md5\"\nsum := md5.Sum(data)\n", "MD5", "import"),
    ("a.py", "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n", "TLS-Legacy", "client or a server"),
    ("a.js", "const c = crypto.createCipheriv('des', key, iv)", "DES", "migration"),
    ("a.py", "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)\n", "AES-ECB", "nonce"),
    ("a.js", "crypto.pbkdf2Sync(pw, salt, 1000, 64, 'sha512')", "Weak-KDF", "stored hashes"),
    ("a.js", "const t = Math.random().toString(36)", "Weak-PRNG", "no codemod rule"),
    ("a.py", "import hashlib\nh = hashlib.md5(x)\n", "MD5", "no MD5 finding at line 1"),
])
def test_unsafe_or_unknown_rewrites_are_declined(path: str, source: str, algorithm: str, reason: str) -> None:
    hits = [c for c in scan_text(path, source + "\n", include_mentions=False) if c.algorithm == algorithm]
    line = 1 if "at line 1" in reason else hits[0].line_start
    result = fix(source + "\n", path, algorithm, line)
    assert not result.applied and result.content == source + "\n"
    assert reason in result.reason


def test_a_rewrite_that_does_not_remove_the_finding_is_declined() -> None:
    # The codemod rewrites the call, but the same line also passes "md5" as data: still a finding.
    src = "import hashlib\nh = hashlib.md5(x); kind = hashlib.new('md5')\n"
    result = fix(src, "a.py", "MD5", 2)
    assert result.applied  # both uses on the line are rewritten together
    src2 = "const h = crypto.createHash('md5') + md5(other)"
    result2 = fix(src2 + "\n", "a.js", "MD5", 1)
    assert not result2.applied and "did not remove" in result2.reason


def test_older_callers_without_a_line_fix_every_safe_finding() -> None:
    src = ("import hashlib\npassword = 'x'\nh0 = hashlib.md5(password)\n\n\n\n\n"
           "a = hashlib.md5(x)\nb = hashlib.md5(y)\n")
    out = apply_deterministic_tier1_fix(src, "MD5")
    assert out.splitlines()[2] == "h0 = hashlib.md5(password)"   # password: left alone
    assert out.splitlines()[7:] == ["a = hashlib.sha256(x)", "b = hashlib.sha256(y)"]
    assert apply_deterministic_tier1_fix("plain text with md5(\n", "MD5") == "plain text with md5(\n"


def test_comments_on_the_finding_s_line_are_left_alone() -> None:
    src = "import hashlib\nh = hashlib.md5(x)  # was: hashlib.md5(y)\n"
    assert fix(src, "a.py", "MD5", 2).content.splitlines()[1] == "h = hashlib.sha256(x)  # was: hashlib.md5(y)"


def test_safety_nets_decline_a_bad_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    from quantumpatch_engine import codemod

    src = "import hashlib\nh = hashlib.md5(x)\n"
    to_sha1 = codemod._rule("bad.sha1", {"MD5"}, {"python"}, r"\bhashlib\.md5\b", "hashlib.sha1", "md5 -> sha1")
    monkeypatch.setattr(codemod, "RULES", [to_sha1])
    assert "introduced a new finding" in fix(src, "a.py", "MD5", 2).reason
    broken = codemod._rule("bad.syntax", {"MD5"}, {"python"}, r"\bhashlib\.md5\(", "hashlib.sha256((", "broken")
    monkeypatch.setattr(codemod, "RULES", [broken])
    assert "would not parse" in fix(src, "a.py", "MD5", 2).reason


def test_verification_keeps_extra_keys() -> None:
    from quantumpatch_engine import Finding

    f = Finding(id="a", scan_id="s", file_path="x.py", line_start=1, line_end=1, language="python", algorithm="MD5",
                verification_json={"syntax_ok": True, "rescan_clean": True, "reverted": True, "added_later": 1})
    dumped = f.model_dump()["verification_json"]
    assert dumped["reverted"] is True and dumped["added_later"] == 1


def test_a_shared_hash_helper_called_with_a_password_is_left_alone(tmp_path) -> None:
    (tmp_path / "lib").mkdir()
    helper = "import crypto from 'crypto'\nexport const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')\n"
    (tmp_path / "lib" / "security.ts").write_text(helper)
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "login.ts").write_text("const ok = stored === security.hash(req.body.password)\n")
    result = codemod_fix(helper, algorithm="MD5", language="typescript", line_start=2, file_path="lib/security.ts",
                         repo_root=tmp_path)
    assert not result.applied
    assert result.reason.startswith("hash() is called with a password at routes/login.ts:1")
    # Without a password caller the same helper is rewritten.
    (tmp_path / "routes" / "login.ts").write_text("const etagless = security.hash(fileBody)\n")
    assert codemod_fix(helper, algorithm="MD5", language="typescript", line_start=2, file_path="lib/security.ts",
                       repo_root=tmp_path).applied


def test_python_helper_and_test_callers_rank_after_product_code(tmp_path) -> None:
    helper = "import hashlib\n\ndef digest(value):\n    return hashlib.sha1(value).hexdigest()\n"
    (tmp_path / "util.py").write_text(helper)
    (tmp_path / "test_util.py").write_text("digest(password)\n")  # top level: walked before users/
    (tmp_path / "users").mkdir()  # product callers must still be reported first
    (tmp_path / "users" / "accounts.py").write_text("from util import digest\nrow.pw = digest(new_password.encode())\n")
    result = codemod_fix(helper, algorithm="SHA-1", language="python", line_start=4, file_path="util.py",
                         repo_root=tmp_path)
    assert "digest() is called with a password at users/accounts.py:2" in result.reason


@pytest.mark.parametrize("source, line, name", [
    ("def outer():\n    x = 1\n    return md5(x)\n", 3, "outer"),
    ("export async function makeHash(v) {\n  return md5(v)\n}\n", 2, "makeHash"),
    ("const h = (v: string): string => md5(v)\n", 1, "h"),
    ("  public String hashIt(String v) {\n    return md5(v);\n  }\n", 2, "hashIt"),
    ("x = md5(y)\n", 1, None),
    ("def b():\n    pass\nx = md5(y)\n", 3, None),                           # a def above at the same indent
    ("  void run() {\n    return new Thread() {\n      md5(x);\n", 3, "run"),  # not a method named Thread
])
def test_enclosing_function(source: str, line: int, name: str | None) -> None:
    from quantumpatch_engine.codemod import _enclosing_function

    assert _enclosing_function(source.splitlines(), line) == name
