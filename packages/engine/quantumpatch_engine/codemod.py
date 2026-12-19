"""Deterministic codemods: fixed, rule-based rewrites for Tier-1 findings (no AI, $0, same result every time).

A codemod only changes the finding's own line, only when the swap is safe in context, and checks
its own work: afterwards the finding must be gone, no other finding may appear, and Python must
still parse. Anything else is declined with a reason, so the caller can hand it to the AI
remediator or a reviewer:

- hashes used on passwords need a password hash (Argon2id/bcrypt), not SHA-256, including a hash
  helper whose callers elsewhere in the repository pass it a password (when given `repo_root`);
- protocols that require MD5 (Content-MD5 headers, ETags, `.md5` checksum files) can't change alone;
- ciphers, AES key sizes and KDF costs change key sizes or stored data: they need a migration;
- Python's ssl.PROTOCOL_* constants: the right fix depends on whether the code is a client or a server;
- Go: the import would have to change too.

Codemods assume the hash or setting isn't compared with stored values (a database column of MD5
digests, say). Re-running the tests of the project, and later the stateful-data classifier, cover that.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from quantumpatch_engine.scanner.comments import CommentMap
from quantumpatch_engine.scanner.engine import (
    _read_text,
    detect_language,
    is_test_path,
    iter_source_files,
    scan_text,
)
from quantumpatch_engine.scanner.layout import detect_test_layout
from quantumpatch_engine.scanner.rules import PASSWORD_NAME


@dataclass(frozen=True)
class CodemodResult:
    applied: bool
    content: str          # the rewritten file, or the original when not applied
    rule: str = ""        # the rule(s) that applied, e.g. "py.hashlib"
    summary: str = ""     # what changed, for logs and PR text
    reason: str = ""      # why it was declined


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    algorithms: frozenset[str]
    languages: frozenset[str]
    pattern: re.Pattern[str]
    replace: str | Callable[[re.Match[str]], str]
    summary: str
    python_import: str = ""   # e.g. "import secrets", added once at the top of a Python file


def _rule(rule_id: str, algorithms: set[str], languages: set[str], pattern: str,
          replace: str | Callable[[re.Match[str]], str], summary: str, python_import: str = "",
          flags: int = 0) -> _Rule:
    return _Rule(rule_id, frozenset(algorithms), frozenset(languages), re.compile(pattern, flags), replace,
                 summary, python_import)


HASHES = {"MD5", "SHA-1"}
JS = {"javascript", "typescript"}
JVM = {"java", "kotlin"}


def _ssl_protocols(m: re.Match[str]) -> str:
    """nginx `ssl_protocols ...;`: drop SSL 2/3 and TLS 1.0/1.1, keep TLS 1.2 and 1.3."""
    return f"{m.group(1)}TLSv1.2 TLSv1.3{m.group(3)}"


RULES: list[_Rule] = [
    # ---- MD5 / SHA-1 -> SHA-256 (same API, longer digest)
    _rule("py.hashlib", HASHES, {"python"}, r"\bhashlib\.(?:md5|sha1)\b", "hashlib.sha256", "hashlib -> sha256"),
    _rule("py.hashlib_new", HASHES, {"python"}, r"""\bhashlib\.new\(\s*(['"])(?:md5|sha-?1)\1""",
          lambda m: f"hashlib.new({m.group(1)}sha256{m.group(1)}", "hashlib.new -> sha256", flags=re.IGNORECASE),
    _rule("js.createHash", HASHES, JS, r"""\bcreateHash\(\s*(['"`])(?:md5|sha-?1)\1\s*\)""",
          lambda m: f"createHash({m.group(1)}sha256{m.group(1)})", "createHash -> sha256", flags=re.IGNORECASE),
    _rule("js.cryptojs", HASHES, JS, r"\bCryptoJS\.(?:MD5|SHA1)\b", "CryptoJS.SHA256", "CryptoJS -> SHA256"),
    _rule("java.messagedigest", HASHES, JVM, r"""\bMessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"\s*\)""",
          'MessageDigest.getInstance("SHA-256")', "MessageDigest -> SHA-256", flags=re.IGNORECASE),
    _rule("java.digestutils", HASHES, JVM, r"\bDigestUtils\.(?:md5|sha1|sha)(Hex)?\(",
          lambda m: f"DigestUtils.sha256{m.group(1) or ''}(", "DigestUtils -> sha256"),
    _rule("cs.create", HASHES, {"csharp"}, r"\b(?:MD5|SHA1)\.Create\(\)", "SHA256.Create()", "-> SHA256.Create()"),
    _rule("php.hash", HASHES, {"php"}, r"\b(?:md5|sha1)(_file)?\(",
          lambda m: f"hash{m.group(1) or ''}('sha256', ", "-> hash('sha256', ...)"),
    _rule("rb.digest", HASHES, {"ruby"}, r"\bDigest::(?:MD5|SHA1)\b", "Digest::SHA256", "Digest -> SHA256"),
    # ---- legacy TLS: raise the floor to 1.2 (1.3-only could lock out older clients)
    _rule("conf.ssl_protocols", {"TLS-Legacy", "TLS-1.2"}, {"nginx", "config"},
          r"(\bssl_protocols\s+)([^;\n]*)(;)", _ssl_protocols, "ssl_protocols -> TLSv1.2 TLSv1.3"),
    _rule("js.minVersion", {"TLS-Legacy"}, JS, r"""\bminVersion(\s*:\s*)(['"])TLSv1(?:\.1)?\2""",
          lambda m: f"minVersion{m.group(1)}{m.group(2)}TLSv1.2{m.group(2)}", "minVersion -> TLSv1.2"),
    _rule("js.secureProtocol", {"TLS-Legacy"}, JS,
          r"""\bsecureProtocol(\s*:\s*)(['"])(?:TLSv1|TLSv1_1|SSLv3|SSLv23)_method\2""",
          lambda m: f"minVersion{m.group(1)}{m.group(2)}TLSv1.2{m.group(2)}", "secureProtocol -> minVersion TLSv1.2"),
    _rule("go.tls_version", {"TLS-Legacy"}, {"go"}, r"\btls\.VersionTLS1[01]\b", "tls.VersionTLS12",
          "tls.VersionTLS10/11 -> VersionTLS12"),
    _rule("java.tls_string", {"TLS-Legacy"}, JVM, r'"TLSv1(?:\.1)?"', '"TLSv1.2"', '"TLSv1" -> "TLSv1.2"'),
    _rule("py.tls_version", {"TLS-Legacy"}, {"python"}, r"\bssl\.TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1)\b",
          "ssl.TLSVersion.TLSv1_2", "TLSVersion -> TLSv1_2"),
    # ---- TLS 1.2 as the ceiling: allow 1.3
    _rule("js.maxVersion", {"TLS-1.2"}, JS, r"""\bmaxVersion(\s*:\s*)(['"])TLSv1\.2\2""",
          lambda m: f"maxVersion{m.group(1)}{m.group(2)}TLSv1.3{m.group(2)}", "maxVersion -> TLSv1.3"),
    _rule("go.max_tls12", {"TLS-1.2"}, {"go"}, r"\b(MaxVersion:\s*)tls\.VersionTLS12\b",
          lambda m: f"{m.group(1)}tls.VersionTLS13", "MaxVersion -> VersionTLS13"),
    # ---- weak randomness -> CSPRNG (same methods)
    _rule("py.random", {"Weak-PRNG"}, {"python"},
          r"\brandom\.(random|randint|randrange|choice|choices|sample|getrandbits|uniform|shuffle)\(",
          lambda m: f"secrets.SystemRandom().{m.group(1)}(", "random -> secrets.SystemRandom()",
          python_import="import secrets"),
    _rule("java.random", {"Weak-PRNG"}, {"java"}, r"\bnew\s+(?:java\.util\.)?Random\(\s*\)",
          "new java.security.SecureRandom()", "new Random() -> SecureRandom"),
]

# Algorithms no codemod handles, and why.
_CIPHER = "replacing a cipher changes key and IV sizes and the ciphertext format: needs a migration"
NEEDS_MIGRATION = {
    "DES": _CIPHER, "3DES": _CIPHER, "RC4": _CIPHER, "Blowfish": _CIPHER,
    "AES-ECB": "moving to an authenticated mode needs a nonce and a tag, and changes the ciphertext format",
    "AES-128": "AES-256 needs a 32-byte key, so key generation and stored ciphertext must change too",
    "Weak-KDF": "changing the password hash or its cost invalidates stored hashes: needs a migration",
}
_PASSWORD_WINDOW = 3   # lines around the finding checked for password names
_INTEROP = re.compile(r"content-md5|\betag\b|x-amz-|md5sum|\.md5(?=['\"`])", re.IGNORECASE)  # .md5 = a file name

# A function definition, to find the helper a flagged hash lives in.
_FUNC_DEF = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:def|function)\s+(\w+)\s*\("                           # def f( / function f(
    r"|^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|\w+\s*=>)"  # const f = (..) =>
    r"|^(?!\s*(?:return|new|throw|else)\b)\s*[\w<>\[\],\s]+\s+(\w+)\s*\([^;]*\)\s*(?:throws [\w., ]+)?\{\s*$"  # Java/C#
)
_CALLER_LANGS = {"python": {"python"}, "javascript": {"javascript", "typescript"},
                 "typescript": {"javascript", "typescript"}, "java": JVM, "kotlin": JVM, "csharp": {"csharp"},
                 "php": {"php"}, "ruby": {"ruby"}}


def _enclosing_function(lines: list[str], line_no: int) -> str | None:
    """Name of the function the (1-based) line is in or defines, looking up to 30 lines up."""
    target_indent = len(lines[line_no - 1]) - len(lines[line_no - 1].lstrip())
    for idx in range(line_no - 1, max(-1, line_no - 31), -1):
        text = lines[idx]
        m = _FUNC_DEF.match(text)
        if m and (idx == line_no - 1 or len(text) - len(text.lstrip()) < target_indent):
            name = next(g for g in m.groups() if g)
            return None if name in {"if", "for", "while", "switch", "catch", "return"} else name
    return None


def _password_caller(repo_root: Path, language: str, func: str) -> str | None:
    """"path:line" of a call to `func` that passes a password-named value (product code before tests)."""
    call = re.compile(rf"\b{re.escape(func)}\s*\(([^\n]*)")
    layout = detect_test_layout(repo_root)
    files = sorted(iter_source_files(repo_root),
                   key=lambda f: is_test_path(f[0].relative_to(repo_root).as_posix(), layout))
    for path, lang in files:
        if lang not in _CALLER_LANGS.get(language, {language}):
            continue
        text = _read_text(path)
        if not text or func not in text:
            continue
        rel = path.relative_to(repo_root).as_posix()
        for no, line in enumerate(text.splitlines(), start=1):
            for m in call.finditer(line):
                if any(PASSWORD_NAME.search(w) for w in re.findall(r"[A-Za-z_]\w*", m.group(1))):
                    return f"{rel}:{no}"
    return None


def _decline(content: str, reason: str) -> CodemodResult:
    return CodemodResult(False, content, reason=reason)


def _hits(content: str, file_path: str, language: str) -> list:
    """Hits in code (comments and mentions don't count)."""
    return [c for c in scan_text(file_path, content, language, include_mentions=False) if not c.in_comment]


def _code_counts(content: str, file_path: str, language: str) -> Counter[tuple[str, str]]:
    """Hits counted by (algorithm, line code). Unlike fingerprints, these don't change when an
    identical line elsewhere is fixed or lines are inserted above."""
    lines = content.splitlines()
    return Counter((c.algorithm, " ".join(lines[c.line_start - 1].split())) for c in _hits(content, file_path, language))


def _add_python_import(content: str, statement: str) -> str:
    """Add `statement` after the module docstring and `from __future__` imports, unless present."""
    module = statement.split()[-1]
    if re.search(rf"^\s*(?:import\s+{module}\b|from\s+{module}\s+import\b)", content, re.MULTILINE):
        return content
    tree = ast.parse(content)
    after = 0
    for node in tree.body:
        is_doc = isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        if (is_doc and after == 0) or (isinstance(node, ast.ImportFrom) and node.module == "__future__"):
            after = node.end_lineno or node.lineno
        else:
            break
    lines = content.splitlines(keepends=True)
    while after == 0 and lines and lines[0].startswith("#!") or (after < 2 and after < len(lines)
                                                                and re.match(r"#.*coding[:=]", lines[after])):
        after += 1
    eol = "\r\n" if "\r\n" in content else "\n"
    return "".join(lines[:after]) + statement + eol + "".join(lines[after:])


def codemod_fix(content: str, *, algorithm: str, language: str | None, line_start: int,
                line_end: int | None = None, file_path: str = "snippet", fingerprint: str = "",
                repo_root: str | Path | None = None) -> CodemodResult:
    """Rewrite one finding with a deterministic rule, or decline with a reason (content unchanged).

    The finding is located by `fingerprint` when given (it survives earlier fixes shifting lines),
    else by `line_start`. With `repo_root`, a hash inside a helper function is only rewritten when
    no caller in the repository passes it a password.
    """
    language = language or detect_language(Path(file_path)) or "unknown"
    if algorithm in NEEDS_MIGRATION:
        return _decline(content, NEEDS_MIGRATION[algorithm])

    hits = [c for c in _hits(content, file_path, language) if c.algorithm == algorithm]
    target = next((c for c in hits if fingerprint and c.fingerprint == fingerprint), None)
    target = target or next((c for c in hits if c.line_start == line_start), None)
    if target is None:
        return _decline(content, f"no {algorithm} finding at line {line_start} (the file changed?)")

    lines = content.splitlines(keepends=True)
    first = target.line_start
    last = min(len(lines), first + max(0, (line_end or line_start) - line_start))
    flagged = "".join(lines[first - 1:last])
    window = "".join(lines[max(0, first - 1 - _PASSWORD_WINDOW):last + _PASSWORD_WINDOW])

    if language == "go" and algorithm in HASHES:
        return _decline(content, "in Go the import (crypto/md5, crypto/sha1) must change too")
    if language == "python" and "PROTOCOL_" in flagged:
        return _decline(content, "ssl.PROTOCOL_* becomes PROTOCOL_TLS_CLIENT or PROTOCOL_TLS_SERVER depending on "
                                 "whether this is a client or a server")
    if algorithm in HASHES and any(PASSWORD_NAME.search(w) for w in re.findall(r"[A-Za-z_]\w*", window)):
        return _decline(content, "a password is hashed here: use Argon2id or bcrypt, not a faster hash")
    if algorithm == "MD5" and _INTEROP.search(window):
        return _decline(content, "a protocol or file format here expects MD5 (Content-MD5, ETag, .md5 files)")
    if algorithm in HASHES and repo_root is not None:
        func = _enclosing_function(content.splitlines(), first)
        caller = _password_caller(Path(repo_root), language, func) if func else None
        if caller:
            return _decline(content, f"{func}() is called with a password at {caller}: use Argon2id or bcrypt "
                                     "and migrate the stored hashes")

    comments = CommentMap(content, language)
    rules = [r for r in RULES if algorithm in r.algorithms and language in r.languages]
    new_lines = list(lines)
    used: list[_Rule] = []
    for idx in range(first - 1, last):
        text = new_lines[idx]
        for rule in rules:
            def sub(m: re.Match[str], rule: _Rule = rule, lineno: int = idx + 1) -> str:
                if comments.in_comment(lineno, m.start()):
                    return m.group(0)
                return rule.replace if isinstance(rule.replace, str) else rule.replace(m)
            changed = rule.pattern.sub(sub, text)
            if changed != text:
                text = changed
                used.append(rule)
        new_lines[idx] = text
    if not used:
        return _decline(content, f"no codemod rule for this {algorithm} use in {language}")

    rewritten = "".join(new_lines)  # same line numbers as `content`
    patched = rewritten
    for statement in sorted({r.python_import for r in used if r.python_import}):
        patched = _add_python_import(patched, statement)

    # Check our own work: still valid Python, the finding is gone, and nothing new appeared.
    if language == "python":
        try:
            ast.parse(patched)
        except SyntaxError as exc:
            return _decline(content, f"the rewrite would not parse ({exc.msg})")
    span = range(first, last + 1)

    def split(text: str) -> tuple[set[str], Counter[tuple[int, str]]]:
        hits = _hits(text, file_path, language)
        on_line = {c.algorithm for c in hits if c.line_start in span}
        return on_line, Counter((c.line_start, c.algorithm) for c in hits if c.line_start not in span)

    before_line, before_rest = split(content)
    after_line, after_rest = split(rewritten)
    if algorithm in after_line:
        return _decline(content, "the rewrite did not remove the finding")
    if after_line - before_line or after_rest != before_rest:
        return _decline(content, "the rewrite introduced a new finding")
    if patched != rewritten and _code_counts(patched, file_path, language) != _code_counts(rewritten, file_path, language):
        return _decline(content, "adding the import changed what the scanner finds")

    return CodemodResult(True, patched, rule=", ".join(dict.fromkeys(r.rule_id for r in used)),
                         summary="; ".join(dict.fromkeys(r.summary for r in used)))


def apply_deterministic_tier1_fix(original_content: str, algorithm: str, *, language: str | None = None,
                                  file_path: str = "snippet", line_start: int | None = None,
                                  line_end: int | None = None, fingerprint: str = "",
                                  repo_root: str | Path | None = None) -> str:
    """Codemod one finding (given `line_start` or `fingerprint`) or, for older callers, every
    `algorithm` finding in the file that a codemod can safely fix. Returns the content, unchanged
    if nothing was safe to rewrite.
    """
    if line_start is not None or fingerprint:
        return codemod_fix(original_content, algorithm=algorithm, language=language, line_start=line_start or 0,
                           line_end=line_end, file_path=file_path, fingerprint=fingerprint,
                           repo_root=repo_root).content

    lang = language or (detect_language(Path(file_path)) if file_path != "snippet" else None)
    lang = lang or _guess_language(original_content)
    if lang is None:
        return original_content
    content, declined = original_content, set()
    while True:
        hits = [c for c in _hits(content, file_path, lang)
                if c.algorithm == algorithm and c.fingerprint not in declined]
        if not hits:
            return content
        result = codemod_fix(content, algorithm=algorithm, language=lang, line_start=hits[0].line_start,
                             file_path=file_path, fingerprint=hits[0].fingerprint, repo_root=repo_root)
        if result.applied:
            content = result.content
        else:
            declined.add(hits[0].fingerprint)


def _guess_language(text: str) -> str | None:
    """For callers that pass neither a language nor a path: Python if it parses, JS if it looks like JS."""
    try:
        ast.parse(text)
        return "python"
    except (SyntaxError, ValueError):
        pass
    if re.search(r"\brequire\(|^\s*import .+ from |\b(?:const|let)\s+\w+\s*=|=>", text, re.MULTILINE):
        return "javascript"
    return None


__all__ = ["RULES", "CodemodResult", "apply_deterministic_tier1_fix", "codemod_fix"]
