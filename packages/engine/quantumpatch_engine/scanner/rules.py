"""PQC detection rules: algorithm catalog + regex patterns per language.

Aligned with the Cryptography Target Matrix (blueprint Step 3):
  Asymmetric KEX (RSA/DH/ECDH)       -> ML-KEM-768 / X25519MLKEM768      Tier 2
  Signatures/JWT (RSA/ECDSA/DSA)      -> ML-DSA-65 / SLH-DSA               Tier 2
  Symmetric & TLS (DES/3DES/RC4/...)  -> AES-256-GCM, TLS 1.3 + hybrid     Tier 1
  Hashes & passwords (MD5/SHA-1/...)  -> SHA-256/384, Argon2id/bcrypt      Tier 1
SHA-256+ and git commit hashes are intentionally NOT flagged (Q&A Precision Rule 2).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass(frozen=True)
class AlgoInfo:
    algorithm: str
    category: str            # asymmetric_kex | signature | symmetric | tls | hash | prng
    fix_tier: str            # tier_1_auto | tier_2_review
    recommended_target: str
    standard_ref: str
    vulnerability: float     # 0-10 base quantum/classical vulnerability
    severity: str            # critical | high | medium | low
    quantum_threat: str      # shor | grover | classical
    # CycloneDX 1.6 hints
    primitive: str
    crypto_functions: tuple[str, ...]
    classical_bits: int
    nist_quantum_level: int = 0


ALGOS: dict[str, AlgoInfo] = {
    "RSA": AlgoInfo("RSA", "asymmetric_kex", "tier_2_review", "ML-KEM-768 (FIPS 203) / X25519MLKEM768 hybrid",
                    "NIST FIPS 203; NIST IR 8547", 9.5, "critical", "shor", "pke", ("encrypt", "decrypt", "keygen"), 112),
    "RSA-Signature": AlgoInfo("RSA-Signature", "signature", "tier_2_review", "ML-DSA-65 (FIPS 204)",
                              "NIST FIPS 204; NIST IR 8547", 9.0, "critical", "shor", "signature", ("sign", "verify"), 112),
    "ECDSA": AlgoInfo("ECDSA", "signature", "tier_2_review", "ML-DSA-65 (FIPS 204)",
                      "NIST FIPS 204; NIST IR 8547", 9.0, "critical", "shor", "signature", ("sign", "verify", "keygen"), 128),
    "DSA": AlgoInfo("DSA", "signature", "tier_2_review", "ML-DSA-65 (FIPS 204)",
                    "NIST FIPS 204; FIPS 186-5 (DSA withdrawn)", 9.5, "critical", "shor", "signature", ("sign", "verify"), 112),
    "Ed25519": AlgoInfo("Ed25519", "signature", "tier_2_review", "ML-DSA-65 (FIPS 204) or hybrid Ed25519+ML-DSA",
                        "NIST FIPS 204; NIST IR 8547", 8.0, "high", "shor", "signature", ("sign", "verify"), 128),
    "ECDH": AlgoInfo("ECDH", "asymmetric_kex", "tier_2_review", "X25519MLKEM768 hybrid / ML-KEM-768 (FIPS 203)",
                     "NIST FIPS 203; NIST IR 8547", 9.0, "critical", "shor", "key-agree", ("keygen",), 128),
    "DH": AlgoInfo("DH", "asymmetric_kex", "tier_2_review", "ML-KEM-768 (FIPS 203)",
                   "NIST FIPS 203; NIST IR 8547", 9.0, "critical", "shor", "key-agree", ("keygen",), 112),
    "JWT-RS256": AlgoInfo("JWT-RS256", "signature", "tier_2_review", "ML-DSA-65 JWS (draft-ietf-cose-dilithium)",
                          "NIST FIPS 204; RFC 7518", 9.0, "critical", "shor", "signature", ("sign", "verify"), 112),
    "JWT-ES256": AlgoInfo("JWT-ES256", "signature", "tier_2_review", "ML-DSA-65 JWS (draft-ietf-cose-dilithium)",
                          "NIST FIPS 204; RFC 7518", 9.0, "critical", "shor", "signature", ("sign", "verify"), 128),
    "DES": AlgoInfo("DES", "symmetric", "tier_1_auto", "AES-256-GCM", "NIST SP 800-131A Rev.2",
                    10.0, "critical", "classical", "block-cipher", ("encrypt", "decrypt"), 56),
    "3DES": AlgoInfo("3DES", "symmetric", "tier_1_auto", "AES-256-GCM", "NIST SP 800-131A Rev.2; SP 800-67 (withdrawn 2024)",
                     9.0, "high", "classical", "block-cipher", ("encrypt", "decrypt"), 112),
    "RC4": AlgoInfo("RC4", "symmetric", "tier_1_auto", "AES-256-GCM", "RFC 7465; NIST SP 800-131A",
                    10.0, "critical", "classical", "stream-cipher", ("encrypt", "decrypt"), 0),
    "Blowfish": AlgoInfo("Blowfish", "symmetric", "tier_1_auto", "AES-256-GCM", "NIST SP 800-131A",
                         8.0, "high", "classical", "block-cipher", ("encrypt", "decrypt"), 64),
    "AES-128": AlgoInfo("AES-128", "symmetric", "tier_1_auto", "AES-256-GCM", "CNSA 2.0; NIST IR 8547 (Grover)",
                        5.0, "medium", "grover", "block-cipher", ("encrypt", "decrypt"), 128, 1),
    "AES-ECB": AlgoInfo("AES-ECB", "symmetric", "tier_1_auto", "AES-256-GCM", "NIST SP 800-38A/38D",
                        7.0, "high", "classical", "block-cipher", ("encrypt", "decrypt"), 128, 1),
    "MD5": AlgoInfo("MD5", "hash", "tier_1_auto", "SHA-256 (or Argon2id/bcrypt for passwords)", "RFC 6151; NIST SP 800-131A",
                    9.0, "high", "classical", "hash", ("digest",), 0),
    "SHA-1": AlgoInfo("SHA-1", "hash", "tier_1_auto", "SHA-256 / SHA-384", "NIST SP 800-131A Rev.2; NIST SHA-1 retirement 2030",
                      8.0, "high", "classical", "hash", ("digest",), 63),
    "SHA-224": AlgoInfo("SHA-224", "hash", "tier_1_auto", "SHA-384", "CNSA 2.0", 4.0, "low", "grover", "hash", ("digest",), 112),
    "Weak-PRNG": AlgoInfo("Weak-PRNG", "prng", "tier_1_auto", "secrets / crypto.randomBytes (CSPRNG)", "NIST SP 800-90A",
                          7.0, "high", "classical", "drbg", ("generate",), 0),
    "Weak-KDF": AlgoInfo("Weak-KDF", "hash", "tier_1_auto", "Argon2id / bcrypt / PBKDF2-SHA256 (600k iters)",
                         "OWASP Password Storage; NIST SP 800-132", 7.0, "high", "classical", "kdf", ("keyderive",), 0),
    "TLS-Legacy": AlgoInfo("TLS-Legacy", "tls", "tier_1_auto", "TLS 1.3 + X25519MLKEM768", "RFC 8996; NIST SP 800-52 Rev.2",
                           8.0, "high", "classical", "other", ("other",), 0),
    "TLS-1.2": AlgoInfo("TLS-1.2", "tls", "tier_1_auto", "TLS 1.3 + X25519MLKEM768", "NIST SP 800-52 Rev.2; NIST IR 8547",
                        6.0, "medium", "shor", "other", ("other",), 128),
}


@dataclass(frozen=True)
class RegexRule:
    rule_id: str
    algorithm: str
    pattern: re.Pattern[str]
    languages: frozenset[str] = field(default_factory=frozenset)  # empty = all
    confidence: float = 0.8
    unless: re.Pattern[str] | None = None   # skip the line if this also matches it
    check: Callable[[str, re.Match[str], str], bool] | None = None  # (line, match, language) -> keep?


def _r(rule_id: str, algorithm: str, pattern: str, languages: set[str] | None = None,
       confidence: float = 0.8, flags: int = re.IGNORECASE, unless: str | None = None,
       check: Callable[[str, re.Match[str], str], bool] | None = None) -> RegexRule:
    return RegexRule(rule_id, algorithm, re.compile(pattern, flags), frozenset(languages or ()), confidence,
                     re.compile(unless, re.IGNORECASE) if unless else None, check)


# ---------------------------------------------------------------- PBKDF2 iteration count

MIN_KDF_ITERATIONS = 10_000
_ITER_KEYWORD = re.compile(r"^(?:iterations?|iter|count|rounds|c)\s*[=:]\s*(.+)$", re.IGNORECASE)
_INT_LITERAL = re.compile(r"^\d+(?:_\d+)*$")  # int() accepts the underscores


def call_args(line: str, open_paren: int) -> list[str]:
    """Top-level arguments of the call whose `(` is at `open_paren`, as far as this line goes."""
    args, depth, current, quote = [], 0, [], None
    for ch in line[open_paren + 1:]:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail:
        args.append(tail)
    return args


def pbkdf2_iterations(line: str, match: re.Match[str], language: str) -> int | None:
    """The iteration count passed to a PBKDF2 call on this line, if it is a number literal.

    Keyword arguments win (`iterations=`, `count=`...). Otherwise the position depends on the API:
    Python's hashlib.pbkdf2_hmac(name, password, salt, iterations) and PyCryptodome's
    PBKDF2(password, salt, dkLen, count) take it 4th; Node's pbkdf2(password, salt, iterations, ...),
    Java's PBEKeySpec(password, salt, iterations, ...) and Go's pbkdf2.Key(...) take it 3rd.
    """
    args = call_args(line, match.end() - 1)
    value = None
    for arg in args:
        kw = _ITER_KEYWORD.match(arg)
        if kw:
            value = kw.group(1).strip()
            break
    else:
        index = 3 if language == "python" else 2
        if len(args) > index and not re.match(r"^\w+\s*=", args[index]):
            value = args[index]
    if value is None or not _INT_LITERAL.match(value):
        return None
    return int(value)


def _weak_kdf(line: str, match: re.Match[str], language: str) -> bool:
    iterations = pbkdf2_iterations(line, match, language)
    return iterations is not None and iterations < MIN_KDF_ITERATIONS


CODE = {"python", "javascript", "typescript", "java", "go", "csharp", "php", "ruby"}
JS = {"javascript", "typescript"}
CONFIG = {"config", "yaml", "json", "xml", "properties", "nginx", "toml", "ini", "env", "dockerfile"}

REGEX_RULES: list[RegexRule] = [
    # ---------------- hashes
    _r("hash.md5", "MD5", r"""(?:\bmd5\s*\(|createHash\(\s*['"]md5['"]|MessageDigest\.getInstance\(\s*"MD5"|\bmd5\.(?:New|Sum)\b|hashlib\.md5|['"]md5['"]\s*\)|\bMD5\.Create\(|Digest::MD5|\bmd5_hex\b|CryptoJS\.MD5)""", CODE, 0.9),
    _r("hash.sha1", "SHA-1", r"""(?:\bsha1\s*\(|createHash\(\s*['"]sha-?1['"]|MessageDigest\.getInstance\(\s*"SHA-?1"|\bsha1\.(?:New|Sum)\b|hashlib\.sha1|['"]sha-?1['"]\s*[,)]|\bSHA1\.Create\(|Digest::SHA1|CryptoJS\.SHA1)""", CODE, 0.85,
       unless=r"hmac"),  # HMAC-SHA1 is still secure: SHA-1 collisions don't break HMAC
    _r("hash.sha224", "SHA-224", r"""(?:hashlib\.sha224|createHash\(\s*['"]sha224['"]|"SHA-224"|sha256\.New224)""", CODE, 0.8),
    # ---------------- symmetric
    _r("hash.django_md5", "MD5", r"""(?:Unsalted)?MD5PasswordHasher""", None, 0.9, 0),
    _r("hash.django_sha1", "SHA-1", r"""(?:Unsalted)?SHA1PasswordHasher""", None, 0.9, 0),
    _r("sym.des", "DES", r"""(?:\bDES\.new\(|Cipher\.getInstance\(\s*"DES[/"]|createCipheriv\(\s*['"]des(?:-(?:cbc|ecb))?['"]|\bdes\.NewCipher\b)""", CODE, 0.9),
    _r("sym.3des", "3DES", r"""(?:\bDES3\.new\(|TripleDES|\bdes\.NewTripleDESCipher\b|DESede|['"]des-ede3-cbc['"]|['"]3des['"])""", CODE, 0.9),
    _r("sym.rc4", "RC4", r"""(?:\bARC4\.new\(|algorithms\.ARC4|['"](?:rc4|arcfour)['"]|\brc4\.NewCipher\b|Cipher\.getInstance\(\s*"(?:RC4|ARCFOUR)")""", None, 0.9),
    _r("sym.blowfish", "Blowfish", r"""(?:\bBlowfish\.new\(|algorithms\.Blowfish|['"]bf-cbc['"]|Cipher\.getInstance\(\s*"Blowfish)""", CODE, 0.85),
    _r("sym.aes_ecb", "AES-ECB", r"""(?:AES\.MODE_ECB|modes\.ECB\(|['"]aes-\d{3}-ecb['"]|Cipher\.getInstance\(\s*"AES(?:/ECB[^"]*)?"\s*\))""", CODE, 0.85),
    _r("sym.aes128", "AES-128", r"""(?:['"]aes-?128-(?:cbc|gcm|ctr|cfb|ofb)['"]|\bAES_128\b|aes128)""", CODE, 0.6),
    # ---------------- asymmetric / signatures
    _r("asym.rsa_gen", "RSA", r"""(?:rsa\.generate_private_key|RSA\.generate\(|generateKeyPair(?:Sync)?\(\s*['"]rsa['"]|KeyPairGenerator\.getInstance\(\s*"RSA"|\brsa\.GenerateKey\b|new\s+RSACryptoServiceProvider|RSA\.importKey|PKCS1_OAEP|PKCS1_v1_5|padding\.OAEP|publicEncrypt\(|privateDecrypt\()""", CODE, 0.9),
    _r("asym.rsa_sign", "RSA-Signature", r"""(?:SHA256withRSA|SHA1withRSA|\brsa\.SignPKCS1v15\b|\brsa\.SignPSS\b|padding\.PSS\(|pkcs1_15\.new|createSign\(\s*['"](?:RSA-)?SHA\d+['"])""", CODE, 0.85),
    _r("asym.ecdsa", "ECDSA", r"""(?:ec\.generate_private_key|\bECDSA\b|\becdsa\.(?:GenerateKey|Sign|SignASN1)\b|KeyPairGenerator\.getInstance\(\s*"EC"|generateKeyPair(?:Sync)?\(\s*['"]ec['"]|SHA256withECDSA|\bSECP256[KR]1\b|prime256v1|\bP-256\b|elliptic\.P256\(\))""", CODE, 0.85),
    _r("asym.dsa", "DSA", r"""(?:dsa\.generate_private_key|\bDSA\.generate\(|KeyPairGenerator\.getInstance\(\s*"DSA"|generateKeyPair(?:Sync)?\(\s*['"]dsa['"]|SHA\d+withDSA)""", CODE, 0.9),
    _r("asym.ed25519", "Ed25519", r"""(?:Ed25519PrivateKey|\bed25519\.(?:GenerateKey|Sign)\b|generateKeyPair(?:Sync)?\(\s*['"]ed25519['"])""", CODE, 0.75),
    _r("asym.ecdh", "ECDH", r"""(?:\bECDH\b|createECDH\(|ec\.ECDH\(\)|X25519PrivateKey|\becdh\.P256\(\)|KeyAgreement\.getInstance\(\s*"ECDH")""", CODE, 0.85),
    _r("asym.dh", "DH", r"""(?:\bdh\.generate_parameters|createDiffieHellman\(|getDiffieHellman\(|KeyAgreement\.getInstance\(\s*"DH"|DiffieHellman)""", CODE, 0.85),
    # ---------------- JWT
    _r("jwt.rs256", "JWT-RS256", r"""['"](?:RS|PS)(?:256|384|512)['"]""", CODE | {"json", "yaml", "env", "properties"}, 0.85),
    _r("jwt.es256", "JWT-ES256", r"""['"]ES(?:256|384|512)['"]""", CODE | {"json", "yaml", "env", "properties"}, 0.85),
    # ---------------- PRNG / KDF
    _r("prng.math_random", "Weak-PRNG", r"""Math\.random\(\)\s*\.toString\(\s*36\s*\)|(?:token|secret|password|salt|nonce|otp|session|key)\w*\s*[:=]\s*[^;\n]*Math\.random\(""", JS, 0.7),
    _r("prng.java_random", "Weak-PRNG", r"""new\s+java\.util\.Random\(|new\s+Random\(\)""", {"java"}, 0.55),
    _r("prng.py_random", "Weak-PRNG", r"""(?:token|secret|password|salt|nonce|otp|session|key)\w*\s*=\s*[^\n]*\brandom\.(?:random|randint|choice|choices|getrandbits)\(""", {"python"}, 0.75),
    _r("kdf.low_iter", "Weak-KDF", r"""(?:\bpbkdf2\w*|\bpbkdf2\.Key|\bPBEKeySpec)\s*\(""", CODE, 0.6,
       check=_weak_kdf),
    # ---------------- key material
    _r("pem.rsa_key", "RSA", r"""-----BEGIN RSA (?:PRIVATE|PUBLIC) KEY-----""", None, 0.9, 0),
    _r("pem.ec_key", "ECDSA", r"""-----BEGIN EC PRIVATE KEY-----""", None, 0.9, 0),
    _r("pem.dsa_key", "DSA", r"""-----BEGIN DSA PRIVATE KEY-----""", None, 0.9, 0),
    # ---------------- TLS / configs
    _r("tls.legacy_proto", "TLS-Legacy", r"""(?:PROTOCOL_TLSv1(?:_1)?\b|PROTOCOL_SSLv[23]|TLSv1(?:\.1)?_method|ssl_protocols[^;\n]*\b(?:SSLv3|TLSv1(?:\.1)?)\b|minVersion\s*[:=]\s*['"]TLSv1(?:\.1)?['"]|secureProtocol\s*[:=]\s*['"](?:TLSv1|SSLv3)|tls\.VersionTLS1[01]\b|\bSSLv3\b|"TLSv1(?:\.1)?")""", None, 0.85),
    _r("tls.12_max", "TLS-1.2", r"""(?:maxVersion\s*[:=]\s*['"]TLSv1\.2['"]|MaxVersion:\s*tls\.VersionTLS12|ssl_protocols\s+TLSv1\.2\s*;|PROTOCOL_TLSv1_2\b)""", None, 0.7),
    _r("tls.weak_cipher", "RC4", r"""ssl_ciphers[^;\n]*(?:RC4|DES|3DES|MD5|NULL|EXPORT)""", CONFIG, 0.8),
]

# Low-confidence "mention" rules (comments, docs strings, variable names). Deliberately noisy:
# the AI analyst is expected to dismiss most of them as false positives with evidence.
MENTION_RULES: list[RegexRule] = [
    _r("mention.md5", "MD5", r"\bMD5\b", CODE, 0.3, 0),
    _r("mention.sha1", "SHA-1", r"\bSHA-?1\b", CODE, 0.3, 0, unless=r"hmac"),
    _r("mention.rsa", "RSA", r"\bRSA\b", CODE, 0.3, 0),
    _r("mention.des", "DES", r"\b(?:3?DES)\b", CODE, 0.25, 0),
]

# Python-specific AST call detection: dotted-call suffix -> algorithm
PY_CALLS: dict[str, str] = {
    "hashlib.md5": "MD5",
    "hashlib.sha1": "SHA-1",
    "hashlib.sha224": "SHA-224",
    "MD5.new": "MD5",
    "SHA.new": "SHA-1",
    "SHA1.new": "SHA-1",
    "DES.new": "DES",
    "DES3.new": "3DES",
    "ARC4.new": "RC4",
    "Blowfish.new": "Blowfish",
    "algorithms.TripleDES": "3DES",
    "algorithms.ARC4": "RC4",
    "algorithms.Blowfish": "Blowfish",
    "modes.ECB": "AES-ECB",
    "rsa.generate_private_key": "RSA",
    "RSA.generate": "RSA",
    "RSA.importKey": "RSA",
    "RSA.import_key": "RSA",
    "PKCS1_OAEP.new": "RSA",
    "PKCS1_v1_5.new": "RSA",
    "pkcs1_15.new": "RSA-Signature",
    "padding.PSS": "RSA-Signature",
    "ec.generate_private_key": "ECDSA",
    "ec.ECDH": "ECDH",
    "DSA.generate": "DSA",
    "dsa.generate_private_key": "DSA",
    "dh.generate_parameters": "DH",
    "X25519PrivateKey.generate": "ECDH",
    "Ed25519PrivateKey.generate": "Ed25519",
    "make_password": "",  # resolved via hasher kwarg; ignored unless weak hasher
}
PY_HASHLIB_NEW = {"md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1", "sha224": "SHA-224", "md4": "MD5"}
PY_ATTRS = {"PROTOCOL_TLSv1": "TLS-Legacy", "PROTOCOL_TLSv1_1": "TLS-Legacy", "PROTOCOL_SSLv23": "TLS-Legacy",
            "PROTOCOL_SSLv3": "TLS-Legacy", "PROTOCOL_SSLv2": "TLS-Legacy", "MODE_ECB": "AES-ECB"}
PY_WEAK_HASHERS = {"MD5PasswordHasher": "MD5", "UnsaltedMD5PasswordHasher": "MD5",
                   "SHA1PasswordHasher": "SHA-1", "UnsaltedSHA1PasswordHasher": "SHA-1"}
PY_RANDOM_FUNCS = {"random", "randint", "choice", "choices", "getrandbits", "randrange", "sample"}
SENSITIVE_NAME = re.compile(r"(token|secret|passw|salt|nonce|otp|session|api_?key|csrf|reset|key)", re.I)
