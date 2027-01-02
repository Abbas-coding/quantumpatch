"""The Rust syntax-tree analyzer (scanner/rust_ast.py). Needs the parsers extra; skipped without it."""

from __future__ import annotations

import time

import pytest

pytest.importorskip("tree_sitter_rust")

from quantumpatch_engine.scanner import parsers, rust_ast
from quantumpatch_engine.scanner.engine import is_test_path, scan_repo_detailed, scan_text


@pytest.fixture(autouse=True)
def _parsers_on(monkeypatch):
    monkeypatch.delenv("QP_PARSERS", raising=False)


def found(src: str, path: str = "src/app.rs") -> set[tuple[int, str]]:
    """(line, algorithm) of everything that isn't likely noise."""
    return {(c.line_start, c.algorithm) for c in scan_text(path, src) if not c.likely_noise}


def algos(body: str) -> set[str]:
    return {a for _, a in found(body)}


def test_grammar_is_available():
    assert parsers.available("rust")
    assert parsers.grammar_for("rust", "src/main.rs") == "rust"


# ----------------------------------------------------------------------- what is found

@pytest.mark.parametrize(("code", "expected"), [
    # rsa, before and since 0.10
    ("use rsa::RsaPrivateKey;\nfn f() { RsaPrivateKey::new(&mut rng, 2048); }", {"RSA"}),
    ("use rsa::PrivateKey;\nfn f() { PrivateKey::new(&mut rng, 2048); }", {"RSA"}),
    ("use rsa::{Oaep, Pkcs1v15Encrypt};\nfn f() { k.encrypt(&mut r, Pkcs1v15Encrypt, d); }", {"RSA"}),
    ("use rsa::pkcs1v15;\nfn f() { pkcs1v15::SigningKey::<Sha256>::new(k); }", {"RSA-Signature"}),
    ("fn f() { k.sign(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &d); }", {"RSA-Signature"}),
    # elliptic curves
    ("use p256::ecdsa::SigningKey;\nfn f() { SigningKey::random(&mut rng); }", {"ECDSA"}),
    ("use k256::ecdh::EphemeralSecret;\nfn f() { EphemeralSecret::random(&mut rng); }", {"ECDH"}),
    ("fn f() { p384::ecdh::diffie_hellman(a, b); }", {"ECDH"}),
    ("use ed25519_dalek::SigningKey;\nfn f() { SigningKey::generate(&mut rng); }", {"Ed25519"}),
    ("use x25519_dalek::StaticSecret;\nfn f() { StaticSecret::random(); }", {"ECDH"}),
    ("use secp256k1::Secp256k1;\nfn f() { Secp256k1::new(); }", {"ECDSA"}),
    # ring and aws-lc-rs
    ("use ring::signature;\nfn f() { v(&signature::RSA_PKCS1_2048_8192_SHA256); }", {"RSA-Signature"}),
    ("use ring::signature::ED25519;\nfn f() { v(&ED25519); }", {"Ed25519"}),
    ("use aws_lc_rs::{agreement, rand};\nfn f() { g(&agreement::X25519); }", {"ECDH"}),
    ("use ring::digest;\nfn f() { digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, d); }", {"SHA-1"}),
    # openssl
    ("use openssl::rsa::Rsa;\nfn f() { Rsa::generate(2048); }", {"RSA"}),
    ("use openssl::ec::EcKey;\nfn f() { EcKey::generate(&group); }", {"ECDSA"}),
    ("use openssl::pkey::PKey;\nfn f() { PKey::generate_x25519(); }", {"ECDH"}),
    ("use openssl::symm::Cipher;\nfn f() { Cipher::des_ede3_cbc(); }", {"3DES"}),
    ("use openssl::symm::Cipher;\nfn f() { Cipher::des_cbc(); }", {"DES"}),
    ("use openssl::symm::Cipher;\nfn f() { Cipher::aes_256_ecb(); }", {"AES-ECB"}),
    ("use openssl::hash::MessageDigest;\nfn f() { MessageDigest::from_name(\"MD5\"); }", {"MD5"}),
    # hashes and ciphers; md-5 and md5 are both imported as `md5`
    ("use md5::{Digest, Md5};\nfn f() { let h = Md5::new(); }", {"MD5"}),
    ("use md5::{Digest, Md5};\nfn f() { <Md5 as Digest>::digest(d); }", {"MD5"}),
    ("fn f() { md5::compute(d); }", {"MD5"}),
    ("use sha1::{Digest, Sha1};\nfn f() { Sha1::digest(d); }", {"SHA-1"}),
    ("use sha1::{Digest, Sha1};\nfn f() { xs.iter().map(Sha1::digest); }", {"SHA-1"}),
    ("type Enc = cbc::Encryptor<des::Des>;", {"DES"}),
    ("type Enc = ecb::Encryptor<aes::Aes256>;", {"AES-ECB"}),
    ("use rc4::{KeyInit, Rc4};\nfn f() { Rc4::new(&key); }", {"RC4"}),
    # HPKE: where the key exchange is chosen
    ("type Kem = hpke::kem::DhP256HkdfSha256;\nfn f() { seal::<Kem>(d); }", {"ECDH"}),
    ("use hpke::kem::X25519HkdfSha256;\nfn f() { hpke::setup_sender::<A, K, X25519HkdfSha256>(m); }", {"ECDH"}),
    # JWT
    ("use jsonwebtoken::{Algorithm, Header};\nfn f() { Header::new(Algorithm::RS256); }", {"JWT-RS256"}),
    ("use jsonwebtoken::EncodingKey;\nfn f() { EncodingKey::from_ec_pem(p); }", {"ECDSA"}),
    # passwords
    ("use sha2::{Digest, Sha256};\nfn f() { Sha256::digest(password.as_bytes()); }", {"Weak-KDF"}),
    ("fn f() { pbkdf2::pbkdf2_hmac::<Sha256>(pw, salt, 1_000u32, &mut out); }", {"Weak-KDF"}),
    ("use ring::pbkdf2;\nconst N: u32 = 500;\nfn f() { pbkdf2::derive(A, NonZeroU32::new(N).unwrap(), s, p, &mut o); }",
     {"Weak-KDF"}),
    # predictable randomness
    ("fn f() { let token: String = (0..32).map(|_| fastrand::alphanumeric()).collect(); }", {"Weak-PRNG"}),
])
def test_finds(code, expected):
    assert algos(code) == expected


@pytest.mark.parametrize("code", [
    # post-quantum and strong algorithms
    "use ml_kem::MlKem768;\nfn f() { MlKem768::generate(&mut rng); }",
    "use aws_lc_rs::unstable::signature::MLDSA_65_SIGNING;\nfn f() { g(&MLDSA_65_SIGNING); }",
    "use sha2::{Digest, Sha256};\nfn f() { Sha256::digest(data); }",
    "use openssl::symm::Cipher;\nfn f() { Cipher::aes_256_gcm(); }",
    # the same names from somewhere else
    "struct RsaPrivateKey;\nimpl RsaPrivateKey { fn new() {} }\nfn f() { RsaPrivateKey::new(); }",
    "use crate::keys::SigningKey;\nfn f() { SigningKey::generate(&mut rng); }",
    "mod rsa;\nfn f() { rsa::PrivateKey::new(); }",
    "use argon2::PublicKey;\nfn f() { PublicKey::new(); }",
    # an import alone, a type in a signature
    "use rsa::RsaPrivateKey;\nuse md5::Md5;",
    "use rsa::RsaPrivateKey;\nstruct S { key: RsaPrivateKey }\nfn f(k: &RsaPrivateKey) {}",
    # SHA-1 where it is still secure
    "use sha1::Sha1;\ntype HmacSha1 = hmac::Hmac<Sha1>;",
    "use sha1::Sha1;\nfn f() { pbkdf2::pbkdf2_hmac::<Sha1>(p, s, 600_000, &mut o); }",
    "use openssl::{hash::MessageDigest, pkcs5::pbkdf2_hmac};\nfn f() { pbkdf2_hmac(p, s, 600_000, MessageDigest::sha1(), &mut o); }",
    "use ring::hmac;\nfn f() { hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, k); }",
    # only compared against, matched, logged or an attribute
    "use jsonwebtoken::Algorithm;\nfn f() { if h.alg == Algorithm::RS256 {} }",
    "use jsonwebtoken::Algorithm;\nfn f() { match a { Algorithm::RS256 | Algorithm::ES256 => 1, _ => 2 }; }",
    "use jsonwebtoken::Algorithm;\nfn f() { matches!(a, Algorithm::RS256); }",
    "fn f() { if alg == \"RS256\" {} }",
    "fn f() { bail!(\"RS256\"); }",
    "fn f() { p.ok_or(\"invalid P-256 point\")?; q.map_err(|_| \"bad P-256 key\")?; return Err(\"no P-256\"); }",
    # the file's own names
    "enum Cipher {\n    Aes128,\n}\nfn f() { run(Cipher::Aes128); }",
    # a hybrid key exchange
    "type Kem = hpke::kem::MlKem768P256;",
    "#[serde(rename = \"RS256\")]\nstruct A;",
    # the operating system's random numbers, and a predictable one that isn't a secret
    "fn f() { let token: [u8; 32] = rand::random(); let secret = rand::rng().random(); }",
    "fn f() { let delay = fastrand::u64(0..100); }",
])
def test_leaves_alone(code):
    assert algos(code) == set()


# ----------------------------------------------------------------------- imports

def test_aliases_globs_and_absolute_paths():
    src = """extern crate rsa as r;
use p256::ecdsa::{SigningKey as P256Key, self as curve};
use openssl as ossl;
use ring::signature::*;
type Key = r::RsaPrivateKey;
fn f() {
    P256Key::random(&mut rng);
    curve::SigningKey::random(&mut rng);
    ossl::rsa::Rsa::generate(2048);
    Ed25519KeyPair::from_pkcs8(d);
    Key::new(&mut rng, 2048);
    ::md5::compute(d);
}
"""
    assert found(src) == {(7, "ECDSA"), (8, "ECDSA"), (9, "RSA"), (10, "Ed25519"), (11, "RSA"), (12, "MD5")}


def test_an_import_counts_only_in_its_own_block():
    src = """fn a() {
    use ed25519_dalek::SigningKey;
    SigningKey::generate(&mut rng);
}
fn b() {
    use p256::ecdsa::SigningKey;
    SigningKey::random(&mut rng);
}
fn c() { SigningKey::random(&mut rng); }
"""
    assert found(src) == {(3, "Ed25519"), (7, "ECDSA")}


# ----------------------------------------------------------------------- macros

def test_macro_arguments():
    src = """use jsonwebtoken::Algorithm;
use p256::ecdsa::SigningKey;
fn f() {
    let a = format!("{:x}", md5::compute(data));
    let b = vec![Algorithm::RS256];
    define_signer!(Es256, SigningKey);
    info!("using {}", x.md5);
}
macro_rules! sign { ($k:expr) => { $k.sign(rsa::Pkcs1v15Sign::new::<$h>(), d) } }
"""
    assert found(src) == {(4, "MD5"), (5, "JWT-RS256"), (6, "ECDSA"), (9, "RSA-Signature")}


# ----------------------------------------------------------------------- tests inside the file

def test_inline_tests_are_marked_as_tests():
    src = """fn ship() { md5::compute(d); }
#[cfg(any(test, feature = "x"))]
fn also_ships() { md5::compute(d); }
#[cfg(not(test))]
fn ships_too() { md5::compute(d); }
#[test]
fn one() { md5::compute(d); }
#[cfg(all(test, unix))]
mod tests {
    #[tokio::test]
    async fn two() { rsa::RsaPrivateKey::new(r, 2048); }
}
"""
    assert found(src) == {(1, "MD5"), (3, "MD5"), (5, "MD5")}
    tests = [c for c in scan_text("src/app.rs", src) if c.in_test_file]
    assert {(c.line_start, c.algorithm) for c in tests} == {(7, "MD5"), (11, "RSA")}
    assert all(c.likely_noise for c in tests)   # kept for the full inventory


def test_cargo_test_paths():
    assert is_test_path("benches/sign.rs") and is_test_path("src/crypto/tests.rs") and is_test_path("src/rsa_test.rs")
    assert not is_test_path("src/attest.rs") and not is_test_path("src/latest.rs")


# ----------------------------------------------------------------------- comments

def test_comments_nest_and_lifetimes_are_not_strings():
    src = """/* a /* nested */ "RS256" */ fn a() {}
fn b<'a>(x: &'a str) { g("RS256"); } // "ES256"
fn c() { let q = '"'; g("PS256"); }
fn d() { let u = r#"http://x" // "#; g("RS384"); }
fn e() { let s = "first
// second"; g("RS512"); }
"""
    assert found(src) == {(2, "JWT-RS256"), (3, "JWT-RS256"), (4, "JWT-RS256"), (6, "JWT-RS256")}


# ----------------------------------------------------------------------- without parsers, and limits

def test_regex_rules_without_the_parsers(monkeypatch):
    monkeypatch.setenv("QP_PARSERS", "off")
    src = """use rsa::RsaPrivateKey;
fn f() {
    RsaPrivateKey::new(&mut rng, 2048);
    md5::compute(d);
    Header::new(Algorithm::RS256);
    // Md5::new()
    let id = Sha256::digest(d);
}
"""
    assert found(src) == {(3, "RSA"), (4, "MD5"), (5, "JWT-RS256")}


def test_a_rust_project_is_no_longer_reported_as_clean(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.rs").write_text("use rsa::RsaPrivateKey;\nfn main() { RsaPrivateKey::new(&mut r, 2048); }\n")
    result = scan_repo_detailed(tmp_path)
    assert result.languages == {"rust": 1}
    assert [c.algorithm for c in result.candidates] == ["RSA"]


@pytest.mark.parametrize("src", [
    "fn f() {" + "{A;" * 60_000 + "rsa::RsaPrivateKey::new()" + "}" * 60_000 + "}",
    "".join(f"use rsa::m{i}::*;\n" for i in range(12_000)) + "fn f() {" + "A::b();" * 20_000 + "}",
    "fn f() { " + 'x("' * 60_000,
    "/*" * 100_000,
    "#[test]fn a(){md5::compute(d);}\n" * 8_000,
    "use a as b; use b as a;\nfn f() { a::x(); md5::compute(d); }",
])
def test_hostile_files_finish(src):
    started = time.monotonic()
    scan_text("src/app.rs", src)
    assert time.monotonic() - started < 30


def test_analyzer_skips_files_without_crypto():
    assert rust_ast.analyze("fn main() { println!(\"hi\"); }", "src/main.rs", "rust") is None


@pytest.mark.parametrize("name", [
    "P-256", "prime256v1", "brainpoolP256r1", "SECP384R1", "ECDSA", "ECDH", "DiffieHellman", "RS256", "ES384", "SHA-1", "sha1",
    "md5", "des-ede3-cbc", "3des", "rc4", "arcfour", "bf-cbc", "aes-128-cbc", "aes-256-ecb", "RSA-SHA1", "SSLv3", "TLSv1",
    "-----BEGIN EC PRIVATE KEY-----", "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
])
def test_every_file_a_regex_rule_matches_is_parsed(name):
    """Otherwise a log message naming it would be reported."""
    assert found(f'fn f() {{ info!("{name}"); }}') == set()
