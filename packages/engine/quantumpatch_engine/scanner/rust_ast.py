"""Rust crypto detection on Tree-sitter syntax trees.

A path such as `RsaPrivateKey::new` says nothing by itself, so every path is resolved to the crate it
comes from first, and only crates known to do cryptography are reported:

* **Imports.** `use rsa::RsaPrivateKey as Key`, `use openssl::{rsa::Rsa, hash::MessageDigest}`,
  `use ring::signature::*`, `extern crate`, `type Key = RsaPrivateKey` and full paths, per module and
  block. A type the file declares itself, or one from `crate::`, is never taken for a crate's.
* **Crates:** RustCrypto (`rsa`, `p256`/`p384`/`k256`..., `md-5`, `sha1`, `des`, `rc4`, `blowfish`, `aes`,
  `ecb`, `pbkdf2`), `ed25519-dalek`, `x25519-dalek`, `ed25519-compact`, `secp256k1`, `md5`, `sha1_smol`,
  `ring` and `aws-lc-rs`, `openssl`, `hpke`, `jsonwebtoken`, `fastrand`.
* **Macro arguments.** `format!("{:x}", md5::compute(data))`: a macro's arguments are only tokens to the
  parser, so paths are put together from those.
* **Inline tests.** `#[cfg(test)] mod tests { ... }` and `#[test]` functions are in the file they test, so
  their line ranges are returned for the scanner to mark as test code.

It also marks names that are only mentions: imports, `match` patterns, comparisons, log and panic messages,
attributes, and SHA-1 inside HMAC, HKDF or PBKDF2, where it is still secure.

Not seen: crypto that a macro generates or another crate wraps, and crates renamed in Cargo.toml.
"""

from __future__ import annotations

import bisect
import re
import sys
from dataclasses import dataclass, field
from typing import Any

from quantumpatch_engine.scanner import parsers
from quantumpatch_engine.scanner.limits import QuietLookup, bounded_eval
from quantumpatch_engine.scanner.rules import (
    MIN_KDF_ITERATIONS,
    NOT_PASSWORD_NAME,
    PASSWORD_NAME,
    SENSITIVE_NAME,
)

# Files without any of these have nothing this module reports or quiets: skip parsing them.
_PREFILTER = re.compile(
    r"rsa|dsa|ecdh|25519|ed448|secp|diffie|p-?(?:192|224|256|384|521)|k256|prime\d|brainpool|\bdh\b|x448|md[45]|sha-?(?:1|224|2\b|3\b)|sha2|sha3|"
    r"\bdes\b|3des|tripledes|rc4|arcfour|blowfish|\bbf[_-]|aes|ecb|pbkdf2|fastrand|ring::|aws_lc_rs|openssl|jsonwebtoken|"
    r"[REP]S(?:256|384|512)|tlsv1|sslv[23]|-----BEGIN|COSE|xmldsig|xmlenc",
    re.IGNORECASE,
)

_UNKNOWN = object()
_MAX_DEPTH = 8
_MAX_TREE_DEPTH = 600   # deeper code is generated or hostile: looking up every name would take minutes
_MAX_GLOBS = 50         # per block or module
Path = tuple[str, ...]

_NIST_CURVES = {"p192", "p224", "p256", "p384", "p521", "k256"}
_RING = {"ring", "aws_lc_rs"}   # aws-lc-rs has ring's API
_CRATES = _NIST_CURVES | _RING | {
    "rsa", "ed25519_dalek", "x25519_dalek", "ed25519_compact", "secp256k1", "md5", "sha1", "sha1_smol", "sha2",
    "sha3", "des", "rc4", "blowfish", "aes", "aes_gcm", "ecb", "hmac", "hkdf", "pbkdf2", "openssl", "jsonwebtoken",
    "fastrand", "hpke",
}

# (crate, type name) -> algorithms, for types that mean the same in every module of the crate
_TYPES: dict[tuple[str, str], list[str]] = {
    ("rsa", "RsaPrivateKey"): ["RSA"],
    ("rsa", "RsaPublicKey"): ["RSA"],
    ("rsa", "PrivateKey"): ["RSA"],   # the names since rsa 0.10
    ("rsa", "PublicKey"): ["RSA"],
    ("rsa", "Oaep"): ["RSA"],
    ("rsa", "EncryptingKey"): ["RSA"],
    ("rsa", "DecryptingKey"): ["RSA"],
    ("rsa", "SigningKey"): ["RSA-Signature"],
    ("rsa", "BlindedSigningKey"): ["RSA-Signature"],
    ("rsa", "VerifyingKey"): ["RSA-Signature"],
    ("rsa", "Pkcs1v15Sign"): ["RSA-Signature"],
    ("rsa", "Pss"): ["RSA-Signature"],
    **{("ed25519_dalek", t): ["Ed25519"] for t in
       ("SigningKey", "VerifyingKey", "ExpandedSecretKey", "Keypair", "SecretKey", "PublicKey")},
    **{("ed25519_compact", t): ["Ed25519"] for t in ("KeyPair", "SecretKey", "PublicKey")},
    **{("x25519_dalek", t): ["ECDH"] for t in ("EphemeralSecret", "ReusableSecret", "StaticSecret")},
    **{("secp256k1", t): ["ECDSA"] for t in ("Secp256k1", "SecretKey", "Keypair", "KeyPair")},
    ("secp256k1", "SharedSecret"): ["ECDH"],
    ("md5", "Md5"): ["MD5"],
    ("md5", "Context"): ["MD5"],
    ("sha1", "Sha1"): ["SHA-1"],
    ("sha1_smol", "Sha1"): ["SHA-1"],
    ("sha2", "Sha224"): ["SHA-224"],
    ("des", "Des"): ["DES"],
    **{("des", t): ["3DES"] for t in ("TdesEde2", "TdesEde3", "TdesEee2", "TdesEee3")},
    ("rc4", "Rc4"): ["RC4"],
    ("blowfish", "Blowfish"): ["Blowfish"],
    ("blowfish", "BlowfishLE"): ["Blowfish"],
    ("aes", "Aes128"): ["AES-128"],
    ("aes_gcm", "Aes128Gcm"): ["AES-128"],
    ("ecb", "Encryptor"): ["AES-ECB"],   # corrected by the cipher argument, see _on_type_arguments
    ("ecb", "Decryptor"): ["AES-ECB"],
    **{(c, t): a for c in _RING for t, a in {
        "RsaKeyPair": ["RSA-Signature"], "EcdsaKeyPair": ["ECDSA"], "Ed25519KeyPair": ["Ed25519"]}.items()},
    ("openssl", "Rsa"): ["RSA"],
    ("openssl", "EcKey"): ["ECDSA"],
    ("openssl", "Dsa"): ["DSA"],
    ("openssl", "Dh"): ["DH"],
}
# Full path of a function -> algorithms
_FUNCTIONS: dict[Path, list[str]] = {
    **{(c, "ecdh", "diffie_hellman"): ["ECDH"] for c in _NIST_CURVES},
    ("md5", "compute"): ["MD5"],
    ("x25519_dalek", "x25519"): ["ECDH"],
    ("secp256k1", "generate_keypair"): ["ECDSA"],
    ("openssl", "sha", "sha1"): ["SHA-1"],
    ("openssl", "sha", "sha224"): ["SHA-224"],
    ("openssl", "sha", "Sha1", "new"): ["SHA-1"],
    ("openssl", "sha", "Sha224", "new"): ["SHA-224"],
    ("openssl", "pkey", "PKey", "generate_ed25519"): ["Ed25519"],
    ("openssl", "pkey", "PKey", "generate_ed448"): ["Ed25519"],
    ("openssl", "pkey", "PKey", "generate_x25519"): ["ECDH"],
    ("openssl", "pkey", "PKey", "generate_x448"): ["ECDH"],
    ("openssl", "pkey", "PKey", "ec_gen"): ["ECDSA"],
}
# Type arguments worth reporting: `cbc::Encryptor<des::Des>`, `hash_all::<Md5>(..)`
_GENERIC_ALGOS = {"MD5", "SHA-1", "SHA-224", "DES", "3DES", "RC4", "Blowfish", "AES-128", "ECDH"}
# Constructions in which a broken hash is still secure, by crate or type name
_SAFE_HASH_USERS = {"hmac", "hkdf", "pbkdf2", "Hmac", "SimpleHmac", "Hkdf", "HkdfExtract", "Oaep"}
_FAST_HASH_CRATES = {"sha2", "sha3"}

_LOG_MACROS = {"print", "println", "eprint", "eprintln", "panic", "unreachable", "unimplemented", "todo", "trace", "debug",
               "info", "warn", "error", "log", "event", "span", "bail", "anyhow", "ensure", "err", "expect"}
_ASSERT_MACROS = {"assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne", "matches",
                  "assert_matches"}
_LOG_METHODS = {"expect", "context", "expect_err", "ok_or", "map_err"}
_STRING_COMPARE = {"eq_ignore_ascii_case", "starts_with", "ends_with", "contains", "eq", "ne"}
_STRINGS = {"string_literal", "raw_string_literal"}
_SCOPES = {"block", "mod_item", "source_file"}
_LOCAL_TYPES = {"struct_item", "enum_item", "union_item", "trait_item"}
_PATHS = {"scoped_identifier", "scoped_type_identifier", "identifier", "type_identifier", "self", "super", "crate",
          "generic_type", "generic_function", "bracketed_type", "qualified_type", "metavariable"}
# A type argument below one of these is part of a signature, not of code that runs
_SIGNATURES = {"parameters", "field_declaration_list", "ordered_field_declaration_list", "function_item", "impl_item",
               "function_signature_item", "trait_item", "where_clause", "type_parameters", "closure_parameters"}


# ----------------------------------------------------------------------------- classifiers

def jws_algos(name: str) -> list[str]:
    if re.fullmatch(r"(?:RS|PS)(?:256|384|512)", name):
        return ["JWT-RS256"]
    if re.fullmatch(r"ES(?:256K?|384|512)", name):
        return ["JWT-ES256"]
    return ["Ed25519"] if name == "EdDSA" else []


def type_algos(path: Path) -> list[str]:
    """What using this type means: `rsa::RsaPrivateKey`, `p256::ecdh::EphemeralSecret`."""
    if len(path) < 2:
        return []
    crate, name = path[0], path[-1]
    if crate in _NIST_CURVES:
        if "ecdh" in path[1:-1] and name in {"EphemeralSecret", "SharedSecret"}:
            return ["ECDH"]
        return ["ECDSA"] if name in {"SigningKey", "VerifyingKey", "SecretKey", "PublicKey"} else []
    if crate in _RING and path[1] == "rsa" and name in {"KeyPair", "PrivateDecryptingKey", "PublicEncryptingKey"}:
        return ["RSA-Signature"] if name == "KeyPair" else ["RSA"]
    if crate == "hpke":   # the classical ones only: MlKem768P256 and XWing are hybrids
        return ["ECDH"] if re.fullmatch(r"(?:DhP\d+|DhK256|X25519|X448)Hkdf\w+", name) else []
    if crate == "ed25519_compact" and path[1] == "x25519":
        return ["ECDH"]
    return _TYPES.get((crate, name), [])


def _openssl_algos(path: Path) -> list[str]:
    """`MessageDigest::md5()`, `Cipher::des_ede3_cbc()`: the algorithm is the method's name."""
    owner, name = path[-2], path[-1]
    if owner in {"MessageDigest", "Md", "MdRef"}:
        return {"md5": ["MD5"], "sha1": ["SHA-1"], "sha224": ["SHA-224"]}.get(name, [])
    if owner == "Cipher":
        if name.startswith("des_ede3"):
            return ["3DES"]
        if name.startswith("des_"):
            return ["DES"]
        if name == "rc4":
            return ["RC4"]
        if name.startswith("bf_"):
            return ["Blowfish"]
        if re.fullmatch(r"aes_\d{3}_ecb", name):
            return ["AES-ECB"]
        if name.startswith("aes_128_"):
            return ["AES-128"]
    return []


def call_algos(path: Path) -> list[str]:
    """The algorithms a call to this function uses."""
    if path in _FUNCTIONS:
        return _FUNCTIONS[path]
    if len(path) < 3:
        return []
    crate, owner, name = path[0], path[-2], path[-1]
    if crate == "openssl" and (found := _openssl_algos(path)):
        return found
    if crate == "jsonwebtoken" and owner in {"EncodingKey", "DecodingKey"}:
        m = re.match(r"from_(rsa|ec|ed)_", name)
        return {"rsa": ["RSA"], "ec": ["ECDSA"], "ed": ["Ed25519"]}[m.group(1)] if m else []
    return type_algos(path[:-1])


def value_algos(path: Path) -> list[str]:
    """The algorithms a constant or enum variant stands for: `ring::signature::ED25519`, `Algorithm::RS256`."""
    if len(path) < 2:
        return []
    crate, name = path[0], path[-1]
    if crate in _RING:
        module = path[1]
        if module == "signature":
            if name.startswith("RSA_"):
                return ["RSA-Signature", "SHA-1"] if "_SHA1_" in name else ["RSA-Signature"]
            if name.startswith("ECDSA_"):
                return ["ECDSA"]
            return ["Ed25519"] if name == "ED25519" else []
        if module == "agreement" and (name.startswith("ECDH_") or name == "X25519"):
            return ["ECDH"]
        if module == "digest" and name == "SHA1_FOR_LEGACY_USE_ONLY":
            return ["SHA-1"]
        if module == "aead" and name == "AES_128_GCM":
            return ["AES-128"]
        return []
    if crate == "jsonwebtoken" and path[-2] == "Algorithm":
        return jws_algos(name)
    if crate == "rsa" and name in {"Pkcs1v15Encrypt", "Pkcs1v15Sign"}:
        return ["RSA"] if name.endswith("Encrypt") else ["RSA-Signature"]
    if name[:1].islower():   # a function passed along: `.map(Md5::digest)`
        return call_algos(path)
    return []


def _known(path: Path) -> bool:
    return bool(type_algos(path) or call_algos(path) or value_algos(path)) or path[0] in {"pbkdf2", "hmac", "sha2", "sha3"}


def _is_password_expr(text: str) -> bool:
    return any(PASSWORD_NAME.search(w) and not NOT_PASSWORD_NAME.search(w) for w in re.findall(r"[A-Za-z_]\w*", text))


# ----------------------------------------------------------------------------- analysis

@dataclass
class RustAnalysis(QuietLookup):
    hits: list[tuple[int, int, str, str, str]] = field(default_factory=list)
    quiet: list[tuple[int, int, frozenset[str] | None, str]] = field(default_factory=list)
    line_starts: list[int] = field(default_factory=list)
    test_lines: list[tuple[int, int]] = field(default_factory=list)   # inline tests, 1-based and inclusive

    def merge_tests(self) -> None:
        merged: list[tuple[int, int]] = []
        for start, end in sorted(self.test_lines):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        self.test_lines = merged

    def in_test(self, line: int) -> bool:
        """Whether this line is in an inline test (`#[cfg(test)]`, `#[test]`)."""
        at = bisect.bisect_right(self.test_lines, (line, sys.maxsize)) - 1
        return at >= 0 and self.test_lines[at][1] >= line


def analyze(text: str, path: str, language: str) -> RustAnalysis | None:
    """Analyse a Rust file, or None when Tree-sitter isn't installed or nothing matches."""
    if not _PREFILTER.search(text) or not parsers.available("rust"):
        return None
    source = text.encode("utf-8", "replace")
    tree = parsers.parse("rust", source)
    return None if tree is None else _Analyzer(text, source, tree).run()


class _Analyzer:
    def __init__(self, text: str, source: bytes, tree: Any):
        self.source = source
        self.tree = tree
        self.line_starts = [0]
        for line in text.splitlines(keepends=True):
            self.line_starts.append(self.line_starts[-1] + len(line.encode("utf-8", "replace")))
        self.line_starts.pop()
        self.out = RustAnalysis(line_starts=self.line_starts)
        self.seen: set[tuple[int, str]] = set()

        # All keyed by the start of the enclosing block, module or file
        self.imports: dict[tuple[int, str], Path] = {}
        self.globs: dict[int, list[Path]] = {}
        self.local: set[tuple[int, str]] = set()
        self.consts: dict[tuple[int, str], Any] = {}
        self.ambiguous: set[tuple[int, str]] = set()
        self.aliases: list[Any] = []
        self.alias_names: set[tuple[int, str]] = set()
        self._scope_chains: dict[int, list[int]] = {}

    # ------------------------------------------------------------------ basics

    def text(self, node: Any) -> str:
        return self.source[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def name_of(self, node: Any, name: str = "name") -> str:
        child = node.child_by_field_name(name)
        return self.text(child).removeprefix("r#") if child is not None else ""

    def line_of(self, byte: int) -> int:
        return bisect.bisect_right(self.line_starts, byte)

    def add(self, evidence: Any, algorithm: str, rule: str, shown: Any, note: str = "") -> None:
        line = self.line_of(evidence.start_byte)
        if (line, algorithm) in self.seen:
            return
        self.seen.add((line, algorithm))
        matched = self.text(shown).split("\n", 1)[0].strip()[:160]
        self.out.hits.append((line, line, algorithm, rule, matched + (f"  [{note}]" if note else "")))

    def quiet(self, node: Any, why: str, algos: frozenset[str] | None = None) -> None:
        self.out.quiet.append((node.start_byte, node.end_byte, algos, why))

    def _scopes(self, node: Any) -> list[int]:
        """Enclosing blocks and modules, innermost first. The file is -1: a block can start at byte 0 too."""
        cur = node
        while cur is not None and cur.type not in _SCOPES:
            cur = cur.parent
        if cur is None or cur.type == "source_file":
            return [-1]
        if (known := self._scope_chains.get(cur.id)) is None:
            known = self._scope_chains[cur.id] = [cur.start_byte, *self._scopes(cur.parent)]
        return known

    # ------------------------------------------------------------------ paths

    def segments(self, node: Any, depth: int = 0) -> Path | None:
        """`pkcs1v15::SigningKey::<Sha256>::new` -> (pkcs1v15, SigningKey, new). A leading "" means `::`."""
        if node is None or node.type not in _PATHS or depth > 2 * _MAX_DEPTH:
            return None
        t = node.type
        if t in {"identifier", "type_identifier", "self", "super", "crate", "metavariable"}:
            return (self.text(node).removeprefix("r#"),)
        if t in {"generic_type", "qualified_type"}:
            return self.segments(node.child_by_field_name("type"), depth + 1)
        if t == "generic_function":
            return self.segments(node.child_by_field_name("function"), depth + 1)
        if t == "bracketed_type":
            return self.segments(node.named_children[0], depth + 1) if node.named_children else None
        name = self.name_of(node)
        path = node.child_by_field_name("path")
        if path is None:
            return ("", name)
        before = self.segments(path, depth + 1)
        return (*before, name) if before else None

    def resolve(self, segs: Path | None, node: Any) -> Path | None:
        """The path from its crate's root, or None when it isn't one of the crates known here."""
        scopes = self._scopes(node)
        for _ in range(_MAX_DEPTH):
            if not segs:
                return None
            first = segs[0]
            if first == "":
                return segs[1:] if len(segs) > 1 and segs[1] in _CRATES else None
            target = None
            for scope in scopes:
                if (scope, first) in self.local:
                    return None
                if (target := self.imports.get((scope, first))) is not None:
                    break
            if target is None:
                for scope in scopes:
                    for prefix in self.globs.get(scope, ()):
                        if _known(found := (*prefix, *segs)):
                            return found
                return segs if first in _CRATES else None
            if target[0] == first:   # `use md5::{self}`, `use rsa;`: the crate itself
                return (*target, *segs[1:]) if first in _CRATES else None
            segs = (*target, *segs[1:])
        return None

    # ------------------------------------------------------------------ constants

    @bounded_eval(_UNKNOWN)
    def value(self, node: Any, depth: int = 0) -> Any:
        """A number or string known from the file: literals, constants, `NonZeroU32::new(N).unwrap()`."""
        if node is None or depth > _MAX_DEPTH:
            return _UNKNOWN
        t = node.type
        if t == "integer_literal":
            raw = re.sub(r"(?<=[\da-fA-F_])(?:[ui](?:8|16|32|64|128|size))$", "", self.text(node)).replace("_", "")
            try:
                return int(raw, 0) if raw[:2].lower() in {"0x", "0o", "0b"} else int(raw)
            except ValueError:
                return _UNKNOWN
        if t == "string_literal":
            return "".join(self.text(c) for c in node.named_children if c.type == "string_content")
        if t in {"parenthesized_expression", "reference_expression", "try_expression"} and node.named_children:
            return self.value(node.named_children[-1], depth + 1)
        if t == "type_cast_expression":
            return self.value(node.child_by_field_name("value"), depth + 1)
        if t == "identifier":
            for scope in self._scopes(node):
                key = (scope, self.text(node))
                if key in self.ambiguous:
                    return _UNKNOWN
                if key in self.consts:
                    return self.value(self.consts[key], depth + 1)
            return _UNKNOWN
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "field_expression" and self.name_of(fn, "field") in {"unwrap", "expect", "into"}:
                return self.value(fn.child_by_field_name("value"), depth + 1)
            segs = self.segments(fn)
            if segs and len(segs) > 1 and segs[-2].startswith("NonZero") and segs[-1] in {"new", "new_unchecked"}:
                args = self._args(node)
                return self.value(args[0], depth + 1) if args else _UNKNOWN
        return _UNKNOWN

    def _args(self, call: Any) -> list[Any]:
        al = call.child_by_field_name("arguments")
        return [c for c in al.named_children if not c.type.endswith("comment")] if al is not None else []

    # ------------------------------------------------------------------ first pass: declarations

    def run(self) -> RustAnalysis:
        calls: list[Any] = []
        values: list[Any] = []
        macros: list[Any] = []
        type_args: list[Any] = []
        stack: list[Any] = [(self.tree.root_node, 0)]
        while stack:
            node, depth = stack.pop()
            if depth > _MAX_TREE_DEPTH:
                raise RecursionError("the code is nested too deeply")
            t = node.type
            if t.endswith("comment"):
                continue
            if t == "use_declaration":
                self.quiet(node, "an import, not a crypto call")
                self._on_use(node.child_by_field_name("argument"), (), self._scopes(node)[0])
                continue
            if t == "extern_crate_declaration":
                crate = self.name_of(node)
                self.imports[(self._scopes(node)[0], self.name_of(node, "alias") or crate)] = (crate,)
                continue
            if t in {"attribute_item", "inner_attribute_item"}:
                self.quiet(node, "an attribute, not a crypto call")
                if t == "attribute_item":
                    self._on_attribute(node)
                elif self._is_test_cfg(node):   # `#![cfg(test)]`: the whole file, or the module it is in
                    self._mark_test(node.parent)
                continue
            if t in _LOCAL_TYPES or t == "mod_item":
                if t == "mod_item":
                    self.quiet(node.child_by_field_name("name"), "a module name")
                outer = self._scopes(node.parent)[0]
                self.local.add((outer, self.name_of(node)))
            elif t == "enum_variant":
                self.quiet(node.child_by_field_name("name"), "a name the file declares")
            elif t == "type_item":
                self._on_alias(node)
            elif t in {"const_item", "static_item"}:
                self._declare((self._scopes(node)[0], self.name_of(node)), node.child_by_field_name("value"))
            elif t == "let_declaration":
                self._on_let(node)
            elif t == "call_expression":
                calls.append(node)
            elif t == "field_identifier":
                self._quiet_name(node)
            elif t in {"scoped_identifier", "identifier"}:
                values.append(node)
                if t == "identifier" and (node.parent is None or node.parent.type != "call_expression"):
                    self._quiet_name(node)
                if t == "scoped_identifier":   # its parts aren't values; type arguments inside it still count
                    path = node.child_by_field_name("path")
                    if path is not None:
                        self._quiet_name(path)
                    if path is not None and path.type not in {"identifier", "scoped_identifier"}:
                        stack.append((path, depth + 1))
                    continue
            elif t in {"macro_invocation", "macro_definition"}:
                macros.append(node)
                continue   # only tokens inside
            elif t == "type_arguments":
                type_args.append(node)
            elif t == "match_pattern" or (t == "let_condition" and node.child_by_field_name("pattern") is not None):
                pattern = node if t == "match_pattern" else node.child_by_field_name("pattern")
                guard = node.child_by_field_name("condition") if t == "match_pattern" else node.child_by_field_name("value")
                end = guard.start_byte if guard is not None and t == "match_pattern" else pattern.end_byte
                self.out.quiet.append((pattern.start_byte, end, None, "a pattern (compared against)"))
                if guard is not None:
                    stack.append((guard, depth + 1))
                continue
            elif t == "binary_expression" and self.name_of(node, "operator") in {"==", "!="}:
                for side in (node.child_by_field_name("left"), node.child_by_field_name("right")):
                    if side is None:
                        continue
                    if side.type in _STRINGS or side.type in {"scoped_identifier", "identifier"}:
                        self.quiet(side, "only compared against")
                    else:
                        stack.append((side, depth + 1))
                continue
            stack.extend((c, depth + 1) for c in reversed(node.children))

        for call in calls:
            self._on_call(call)
        for macro in macros:
            self._on_macro(macro)
        for value in values:
            self._on_value(value)
        for args in type_args:
            self._on_type_arguments(args)
        for alias in self.aliases:
            self._on_kem_alias(alias)
        self.out.hits.sort()
        self.out.merge_tests()
        return self.out

    def _quiet_name(self, node: Any) -> None:
        """A variable, field or module (`ecdsa::Signer`): what it refers to is resolved, its name is no evidence."""
        while node.type == "scoped_identifier":   # `ecdsa::Es256Signer`: only the module in front of the type
            name = node.child_by_field_name("name")
            if name is not None and name.type == "identifier":
                self._quiet_name(name)
            node = node.child_by_field_name("path")
            if node is None:
                return
        if node.type == "identifier" and (name := self.text(node))[:1].islower() and _PREFILTER.search(name):
            self.quiet(node, "the name of a variable, field or module")

    def _on_use(self, node: Any, prefix: Path, scope: int, depth: int = 0) -> None:
        if node is None or depth > _MAX_DEPTH:
            return
        t = node.type
        if t in {"identifier", "scoped_identifier", "crate", "super"}:
            segs = self.segments(node)
            if segs:
                self.imports[(scope, segs[-1])] = (*prefix, *segs)
        elif t == "self" and prefix:   # `use openssl::rsa::{self, Rsa}`
            self.imports[(scope, prefix[-1])] = prefix
        elif t == "use_as_clause":
            path = node.child_by_field_name("path")
            segs = self.segments(path)
            if segs:
                full = prefix if segs == ("self",) and prefix else (*prefix, *segs)
                self.imports[(scope, self.name_of(node, "alias"))] = full
        elif t == "use_wildcard":
            segs = self.segments(node.named_children[0]) if node.named_children else ()
            if segs is not None:
                full = (*prefix, *segs)
                full = full[1:] if full[:1] == ("",) else full
                found = self.globs.setdefault(scope, [])
                if full and full[0] in _CRATES and len(found) < _MAX_GLOBS:
                    found.append(full)
        elif t == "scoped_use_list":
            path = node.child_by_field_name("path")
            segs = self.segments(path) if path is not None else ()
            if segs is not None:
                self._on_use(node.child_by_field_name("list"), (*prefix, *segs), scope, depth + 1)
        elif t == "use_list":
            for child in node.named_children:
                self._on_use(child, prefix, scope, depth + 1)

    def _on_alias(self, node: Any) -> None:
        scope, name = self._scopes(node)[0], self.name_of(node)
        target = self.segments(node.child_by_field_name("type"))
        if target and target != (name,):
            self.imports[(scope, name)] = target
            self.aliases.append(node)
            self.alias_names.add((scope, name))
        else:
            self.local.add((scope, name))

    def _on_kem_alias(self, node: Any) -> None:
        """`type Kem = hpke::kem::DhP256HkdfSha256;` is where HPKE's algorithm is chosen."""
        kind = node.child_by_field_name("type")
        path = self.resolve(self.segments(kind), node)
        if path is not None and path[0] == "hpke":
            self._report(path, type_algos(path), node, node)

    def _declare(self, key: tuple[int, str], value: Any) -> None:
        if key in self.consts or value is None:
            self.ambiguous.add(key)
        else:
            self.consts[key] = value

    def _on_let(self, node: Any) -> None:
        pattern = node.child_by_field_name("pattern")
        if pattern is not None and pattern.type == "identifier":
            key = (self._scopes(node)[0], self.text(pattern))
            self._declare(key, node.child_by_field_name("value"))
            if any(c.type == "mutable_specifier" for c in node.children):
                self.ambiguous.add(key)

    # ------------------------------------------------------------------ inline tests

    def _is_test_cfg(self, attribute: Any) -> bool:
        """`#[cfg(test)]`, `#[cfg(all(test, unix))]`, `#[test]`, `#[tokio::test]`. Code that is also built without
        tests, `any(test, ...)` or `not(test)`, isn't test code."""
        text = re.sub(r"\s+", "", self.text(attribute)).lstrip("#!")
        if re.match(r"\[(?:\w+::)*test(?:\]|\()", text):
            return True
        return bool(re.match(r"\[cfg\((?:test\)|all\((?:[^()]*,)?test[,)])", text))

    def _on_attribute(self, node: Any) -> None:
        if not self._is_test_cfg(node):
            return
        item = node.next_named_sibling
        while item is not None and (item.type == "attribute_item" or item.type.endswith("comment")):
            item = item.next_named_sibling
        if item is not None:
            self._mark_test(item)

    def _mark_test(self, node: Any) -> None:
        self.out.test_lines.append((self.line_of(node.start_byte), self.line_of(max(node.start_byte, node.end_byte - 1))))

    # ------------------------------------------------------------------ second pass: uses

    def _report(self, path: Path, algos: list[str], evidence: Any, shown: Any) -> None:
        rule = {"jsonwebtoken": "rust.jwt", "openssl": "rust.openssl"}.get(path[0], "rust.crate")
        for algo in algos:
            self.add(evidence, algo, rule, shown, "" if self.text(evidence).startswith(path[0]) else "::".join(path))

    def _on_call(self, call: Any) -> None:
        fn = call.child_by_field_name("function")
        if fn is None:
            return
        args = self._args(call)
        if fn.type == "field_expression":
            method = self.name_of(fn, "field")
            why = ("an error message" if method in _LOG_METHODS else
                   "only compared against" if method in _STRING_COMPARE else "")
            for a in args if why else ():
                if a.type == "closure_expression":   # `.map_err(|_| "invalid P-256 point")`
                    a = a.child_by_field_name("body")
                if a is not None and a.type in _STRINGS:
                    self.quiet(a, why)
            return
        if fn.type == "identifier" and self.text(fn) == "Err" and args and args[0].type in _STRINGS:
            self.quiet(args[0], "an error message")
            return
        path = self.resolve(self.segments(fn), call)
        if path is None:
            return
        self._check_call(path, args, call)

    def _check_call(self, path: Path, args: list[Any], call: Any) -> None:
        crate = path[0]
        if crate == "pbkdf2" or path[:3] == ("openssl", "pkcs5", "pbkdf2_hmac") or (crate in _RING and path[1:] == ("pbkdf2", "derive")):
            self._check_pbkdf2(path, args, call)
            return
        if crate == "fastrand":
            self._check_random(call, call)
            return
        if crate in _FAST_HASH_CRATES and path[-1] == "digest" and args and _is_password_expr(self.text(args[0])):
            self.add(call, "Weak-KDF", "rust.fast_hash_password", call, f"{'::'.join(path)} of a password")
            return
        if path[0] == "openssl" and path[-2:] == ("MessageDigest", "from_name") and args:
            name = self.value(args[0])
            if isinstance(name, str):
                self._report(path, {"md5": ["MD5"], "sha1": ["SHA-1"], "sha224": ["SHA-224"]}.get(
                    name.lower().replace("-", ""), []), call, call)
            return
        if crate == "ecb":   # the cipher decides: reported from its type argument
            fn = call.child_by_field_name("function")
            if fn is not None and "<" in self.text(fn):
                return
        self._report(path, call_algos(path), call, call)

    def _check_pbkdf2(self, path: Path, args: list[Any], call: Any) -> None:
        index = 1 if path[0] in _RING else 2
        self.quiet(call, "SHA-1 inside PBKDF2 is still secure", frozenset({"SHA-1"}))
        for a in args:   # MessageDigest::sha1() is an argument here
            if a.type == "call_expression":
                self.seen.add((self.line_of(a.start_byte), "SHA-1"))
        rounds = self.value(args[index]) if len(args) > index else None
        if isinstance(rounds, int):
            if rounds < MIN_KDF_ITERATIONS:
                self.add(call, "Weak-KDF", "rust.pbkdf2", call, f"{rounds} iterations")
            else:
                self.quiet(call, f"PBKDF2 uses {rounds} iterations", frozenset({"Weak-KDF"}))

    def _check_random(self, node: Any, shown: Any) -> None:
        """fastrand is predictable: a finding when the value becomes a secret."""
        cur, sink = node.parent, ""
        while cur is not None and not sink and cur.type not in {"block", "function_item", "source_file"}:
            if cur.type == "let_declaration":
                sink = self.name_of(cur, "pattern")
            elif cur.type == "field_initializer":
                sink = self.name_of(cur, "field")
            cur = cur.parent
        if sink and SENSITIVE_NAME.search(sink) and sink.strip("_").lower() not in {"key", "keys"}:
            self.add(shown, "Weak-PRNG", "rust.random_secret", shown, f"goes to {sink}")

    def _on_value(self, node: Any) -> None:
        parent = node.parent
        if parent is None or parent.type in {"scoped_identifier", "scoped_type_identifier", "generic_type",
                                             "generic_function", "field_initializer_list"}:
            return
        if parent.type == "call_expression" and parent.child_by_field_name("function") == node:
            return
        if node.type == "identifier" and not self.text(node)[:1].isupper():   # a variable, not a constant
            return
        segs = self.segments(node)
        path = self.resolve(segs, node)
        if path is not None:
            self._report(path, value_algos(path), node, node)
        elif segs and len(segs) > 1 and any((scope, segs[0]) in self.local for scope in self._scopes(node)):
            self.quiet(node, "a name the file declares")   # `OpenSshCipher::Aes128Ctr`

    def _on_type_arguments(self, node: Any) -> None:
        owner = node.parent
        if owner is None:
            return
        cur = owner.parent
        while cur is not None and cur.type not in {"block", "type_item", "let_declaration", "call_expression", "source_file"}:
            if cur.type in _SIGNATURES:
                return
            cur = cur.parent
        segs = self.segments(owner) or ()
        outer = self.resolve(segs, node) or segs
        safe = bool(_SAFE_HASH_USERS & {outer[0], outer[-1], *outer[-2:-1]}) if outer else False
        for arg in node.named_children:
            if arg.type not in _PATHS:
                continue
            if arg.type == "type_identifier" and any((s, self.text(arg)) in self.alias_names for s in self._scopes(node)):
                self.quiet(arg, "an alias, reported where it is declared")
                continue
            path = self.resolve(self.segments(arg), node)
            algos = [a for a in type_algos(path) if a in _GENERIC_ALGOS] if path else []
            if outer and outer[0] == "ecb" and path:   # ECB is the bigger problem, whatever the AES key size
                algos = ["AES-ECB"] if path[0] == "aes" else algos
            if not algos or path is None:
                continue
            if safe and algos[0] in {"MD5", "SHA-1", "SHA-224"}:
                self.quiet(arg, f"{algos[0]} inside HMAC, HKDF, PBKDF2 or OAEP is still secure", frozenset(algos))
                continue
            self._report(path, algos, arg, owner)

    # ------------------------------------------------------------------ macro arguments

    def _on_macro(self, macro: Any) -> None:
        if macro.type == "macro_definition":   # what each rule expands to
            name, stack = "", [rule.child_by_field_name("right") for rule in macro.children if rule.type == "macro_rule"]
        else:
            name = (self.segments(macro.child_by_field_name("macro")) or ("",))[-1]
            stack = [c for c in macro.children if c.type == "token_tree"]
        compares = name in _ASSERT_MACROS
        one_line = macro.start_point[0] == macro.end_point[0]
        while stack:
            tree = stack.pop()
            if tree is None:
                continue
            children = tree.children
            i = 0
            while i < len(children):
                node = children[i]
                i += 1
                if node.type == "token_tree":
                    stack.append(node)
                elif node.type in _STRINGS and (compares or name in _LOG_MACROS):
                    self.quiet(node, "only compared against" if compares else "a log or error message")
                elif node.type in {"identifier", "crate", "self", "super"}:
                    segs = [self.text(node).removeprefix("r#")]
                    member = i > 1 and children[i - 2].type == "."   # `x.md5`: a field or method
                    last = node
                    while i + 1 < len(children) and children[i].type == "::":
                        if children[i + 1].type == "identifier":
                            last = children[i + 1]
                            segs.append(self.text(last))
                            i += 2
                        elif children[i + 1].type == "<" and (after := self._past_generics(children, i + 1)):
                            i = after
                        else:
                            break
                    for part in (node, last):
                        if part is not last or not (i < len(children) and children[i].type == "token_tree"):
                            self._quiet_name(part)
                    called = i < len(children) and children[i].type == "token_tree" and self.text(children[i])[:1] == "("
                    if member or (len(segs) == 1 and not called and not segs[0][:1].isupper()):
                        continue
                    path = self.resolve(tuple(segs), node)
                    if path is None:
                        continue
                    if called and path[0] == "fastrand":
                        self._check_random(macro, macro if one_line else node)
                    elif called:
                        self._report(path, call_algos(path), node, macro if one_line else node)
                    elif compares:
                        self.out.quiet.append((node.start_byte, last.end_byte, None, "only compared against"))
                    else:
                        # A type on its own (`define_signer!(Es256, SigningKey)`) is what the macro will use
                        named = type_algos(path) if name and name not in _LOG_MACROS and path[-1][:1].isupper() else []
                        self._report(path, value_algos(path) or named, node, macro if one_line else node)

    def _past_generics(self, children: list[Any], start: int) -> int:
        """The index after the `>` that closes the `<` at `start`, or 0."""
        depth = 0
        for i in range(start, min(len(children), start + 64)):
            t = children[i].type
            depth += {"<": 1, ">": -1, ">>": -2}.get(t, 0)
            if depth <= 0:
                return i + 1
        return 0
