"""Deterministic codemod transforms for Tier-1 safe cryptographic upgrades ($0 LLM)."""

from __future__ import annotations

import re


def apply_deterministic_tier1_fix(original_content: str, algorithm: str) -> str:
    """Apply safe deterministic Tier-1 cryptographic replacements (hashes, weak ciphers, TLS)."""
    updated = original_content
    alg = algorithm.upper()
    if "MD5" in alg:
        updated = re.sub(r"\bhashlib\.md5\b", "hashlib.sha256", updated)
        updated = re.sub(r"hashlib\.new\(\s*['\"]md5['\"]", "hashlib.new('sha256'", updated, flags=re.IGNORECASE)
        updated = re.sub(r"createHash\(\s*['\"]md5['\"]\s*\)", "createHash('sha256')", updated, flags=re.IGNORECASE)
        updated = re.sub(r"CryptoJS\.MD5\b", "CryptoJS.SHA256", updated)
        updated = re.sub(
            r"MessageDigest\.getInstance\(\s*['\"]MD5['\"]\s*\)",
            'MessageDigest.getInstance("SHA-256")',
            updated,
        )
    elif "SHA-1" in alg or "SHA1" in alg:
        updated = re.sub(r"\bhashlib\.sha1\b", "hashlib.sha256", updated)
        updated = re.sub(r"hashlib\.new\(\s*['\"]sha-?1['\"]", "hashlib.new('sha256'", updated, flags=re.IGNORECASE)
        updated = re.sub(r"createHash\(\s*['\"]sha1['\"]\s*\)", "createHash('sha256')", updated, flags=re.IGNORECASE)
        updated = re.sub(r"CryptoJS\.SHA1\b", "CryptoJS.SHA256", updated)
        updated = re.sub(
            r"MessageDigest\.getInstance\(\s*['\"]SHA-?1['\"]\s*\)",
            'MessageDigest.getInstance("SHA-256")',
            updated,
        )
    elif "TLS" in alg:
        updated = re.sub(r"PROTOCOL_TLSv1(?:_1|_2)?", "PROTOCOL_TLS_CLIENT", updated)
        updated = re.sub(r"TLSv1(?:\.0|\.1|\.2)?", "TLSv1.3", updated)
    elif "AES-128" in alg or "AES-ECB" in alg:
        updated = re.sub(r"aes-128-(cbc|ecb|ctr|gcm)", "aes-256-gcm", updated, flags=re.IGNORECASE)
        updated = re.sub(r"AES\.MODE_ECB", "AES.MODE_GCM", updated)
    elif "DES" in alg or "RC4" in alg:
        updated = re.sub(
            r"createCipheriv\(\s*['\"](?:des|des-ede3|rc4)['\"]",
            "createCipheriv('aes-256-gcm'",
            updated,
            flags=re.IGNORECASE,
        )
    elif "PRNG" in alg:
        if "random." in updated and "import secrets" not in updated:
            updated = "import secrets\n" + updated
        updated = re.sub(
            r"\brandom\.(randint|randrange|choice|choices|sample|random)\b",
            r"secrets.SystemRandom().\1",
            updated,
        )
    return updated


__all__ = ["apply_deterministic_tier1_fix"]
