"""Cryptographic dependency & lockfile PQC readiness auditor.

Inspects manifests & lockfiles inside the path-jailed repository clone and classifies
crypto/TLS libraries against PQC readiness (pqc_ready, hybrid_capable, classical_only,
deprecated_unsafe).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from quantumpatch_engine.tools import SKIP_DIRS

# Curated PQC library catalog (lowercase package name -> metadata)
CRYPTO_DEP_CATALOG: dict[str, dict[str, str]] = {
    # PQC-native / hybrid-capable
    "liboqs": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Open Quantum Safe library providing NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA).",
        "recommended_upgrade": "Keep updated to >=0.10.0 for finalized FIPS 203/204/205 parameter sets.",
    },
    "oqs": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Python bindings for liboqs PQC primitives.",
        "recommended_upgrade": "Keep aligned with finalized NIST ML-KEM-768 / ML-DSA-65.",
    },
    "pqcrypto": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Post-quantum cryptography primitives package.",
        "recommended_upgrade": "Verify alignment with NIST FIPS 203/204 OIDs.",
    },
    "cryptography": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Modern Python crypto library; classical RSA/ECDSA calls remain Shor-vulnerable, TLS/OpenSSL 3.5+ supports X25519MLKEM768.",
        "recommended_upgrade": "Upgrade to >=43.0 + OpenSSL 3.5+ for hybrid X25519MLKEM768 and eliminate MD5/SHA-1/RSA-2048.",
    },
    "bouncycastle": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "BouncyCastle >=1.78 includes ML-KEM/ML-DSA; older versions only offer classical RSA/ECDSA.",
        "recommended_upgrade": "Upgrade to BouncyCastle >=1.79 and migrate key exchange/signatures to ML-KEM / ML-DSA.",
    },
    "bcprov": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "BouncyCastle JCE provider; >=1.78 supports NIST FIPS 203/204.",
        "recommended_upgrade": "Upgrade bcprov-jdk18on >=1.79 and enable ML-KEM/ML-DSA.",
    },
    "golang.org/x/crypto": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Go extended crypto; Go 1.24+ stdlib crypto/mlkem + crypto/tls supports X25519MLKEM768.",
        "recommended_upgrade": "Use Go 1.24+ stdlib crypto/mlkem and Argon2id/SHA-256.",
    },
    # Classical-only (Shor-vulnerable for asymmetric/JWT/SSH/TLS)
    "pycryptodome": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Provides classical RSA/ECDSA/AES/DES; lacks native NIST ML-KEM/ML-DSA.",
        "recommended_upgrade": "Use AES-256-GCM / SHA-256 for symmetric/hash and pair with liboqs/OpenSSL 3.5+ for PQC KEX.",
    },
    "pycryptodomex": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Classical cryptography suite without NIST PQC key exchange or signatures.",
        "recommended_upgrade": "Migrate asymmetric key exchange/signatures to ML-KEM-768 / ML-DSA-65.",
    },
    "pyopenssl": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Wrapper around OpenSSL; requires OpenSSL 3.5+ for hybrid PQC TLS groups.",
        "recommended_upgrade": "Prefer stdlib ssl/cryptography on OpenSSL 3.5+ with TLS 1.3 + X25519MLKEM768.",
    },
    "paramiko": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "SSH client/server using classical RSA/ECDSA/Curve25519 key exchange.",
        "recommended_upgrade": "Enable OpenSSH >=9.9 hybrid sntrup761x25519 / mlkem768x25519-sha256 at transport layer.",
    },
    "pyjwt": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "JWT library supporting RS256/ES256 (Shor-broken); no finalized ML-DSA JWS yet.",
        "recommended_upgrade": "Plan migration to ML-DSA-65 JWS (draft-ietf-cose-dilithium) and shorten token lifetimes.",
    },
    "python-jose": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "JWT/JOSE library using classical RSA/ECDSA; also unmaintained upstream.",
        "recommended_upgrade": "Migrate to PyJWT + prepare ML-DSA-65 signature transition.",
    },
    "jsonwebtoken": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Node.js JWT signing using classical RS256/ES256 (Shor-vulnerable).",
        "recommended_upgrade": "Plan ML-DSA JWS migration and prefer short-lived tokens.",
    },
    "jose": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "JS/TS JOSE library using classical asymmetric signatures & ECDH.",
        "recommended_upgrade": "Track WebCrypto/OpenSSL 3.5 ML-DSA & ML-KEM support for JWS/JWE.",
    },
    "node-forge": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Pure-JS RSA/DES/MD5/TLS1.2 toolkit; classical-only and legacy-heavy.",
        "recommended_upgrade": "Replace with Node.js native crypto (OpenSSL 3.5+ for PQC TLS) + AES-256-GCM/SHA-256.",
    },
    "bcrypt": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Password hashing KDF (symmetric/memory-hard); quantum-safe against Shor.",
        "recommended_upgrade": "Maintain work factor >=12 or consider Argon2id for new systems.",
    },
    "bcryptjs": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Password hashing KDF; unaffected by Shor's algorithm.",
        "recommended_upgrade": "Maintain strong salt rounds (>=12).",
    },
    "argon2-cffi": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "OWASP-recommended memory-hard password KDF (Argon2id); quantum-resistant.",
        "recommended_upgrade": "No PQC replacement required.",
    },
    "argon2": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Memory-hard password KDF (Argon2id); quantum-resistant.",
        "recommended_upgrade": "No PQC replacement required.",
    },
    "passlib": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Supports Argon2/bcrypt (safe) alongside legacy MD5/SHA1 crypt schemes.",
        "recommended_upgrade": "Ensure default scheme is argon2 or bcrypt_sha256, never md5_crypt/sha1_crypt.",
    },
    "crypto-js": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "high",
        "quantum_note": "Discontinued JS crypto library often used for MD5/SHA-1/ECB/AES-128 without CSPRNG guarantees.",
        "recommended_upgrade": "Replace with Web Crypto API / Node.js crypto using AES-256-GCM and SHA-256.",
    },
    "pycrypto": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "critical",
        "quantum_note": "Unmaintained & vulnerable classical crypto library (CVE-2013-7459).",
        "recommended_upgrade": "Remove pycrypto immediately; replace with cryptography >=43.0 + PQC roadmap.",
    },
}


def _match_catalog(pkg_name: str) -> tuple[str, dict[str, str]] | None:
    low = pkg_name.lower().strip()
    if low in CRYPTO_DEP_CATALOG:
        return low, CRYPTO_DEP_CATALOG[low]
    for key, meta in CRYPTO_DEP_CATALOG.items():
        if key in low:
            return key, meta
    return None


def _parse_requirements_lines(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*([=<>!~].*)?$", line)
        if not m:
            continue
        pkg, ver = m.group(1), (m.group(2) or "*").strip()
        matched = _match_catalog(pkg)
        if matched:
            _, meta = matched
            hits.append(
                {
                    "name": pkg,
                    "version": ver,
                    "ecosystem": "python",
                    "manifest_file": rel_path,
                    **meta,
                }
            )
    return hits


def _parse_package_json(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return hits
    deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
    for pkg, ver in deps.items():
        matched = _match_catalog(str(pkg))
        if matched:
            _, meta = matched
            hits.append(
                {
                    "name": str(pkg),
                    "version": str(ver),
                    "ecosystem": "node",
                    "manifest_file": rel_path,
                    **meta,
                }
            )
    return hits


def _parse_package_lock(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return hits
    packages = data.get("packages") or {}
    seen: set[str] = set()
    if isinstance(packages, dict) and packages:
        for pkg_path, info in packages.items():
            if not pkg_path:
                continue
            pkg = pkg_path.split("node_modules/")[-1]
            if pkg in seen:
                continue
            matched = _match_catalog(pkg)
            if matched and isinstance(info, dict):
                seen.add(pkg)
                _, meta = matched
                hits.append(
                    {
                        "name": pkg,
                        "version": str(info.get("version", "*")),
                        "ecosystem": "node-lockfile",
                        "manifest_file": rel_path,
                        **meta,
                    }
                )
    return hits


def _parse_go_mod(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.strip()
        for key, meta in CRYPTO_DEP_CATALOG.items():
            if key in line.lower():
                parts = line.split()
                ver = parts[1] if len(parts) >= 2 else "*"
                hits.append(
                    {
                        "name": parts[0] if parts else key,
                        "version": ver,
                        "ecosystem": "go",
                        "manifest_file": rel_path,
                        **meta,
                    }
                )
    return hits


def audit_repo_dependencies(scan_id: str, repo_local_path: str | None) -> dict[str, Any]:
    """Audit manifests and lockfiles in repo_local_path for PQC library readiness."""
    if not repo_local_path or not Path(repo_local_path).is_dir():
        return {
            "scan_id": scan_id,
            "manifests_scanned": [],
            "total_crypto_deps": 0,
            "summary": {"pqc_ready": 0, "hybrid_capable": 0, "classical_only": 0, "deprecated_unsafe": 0},
            "dependencies": [],
        }

    root = Path(repo_local_path).resolve()
    manifests_scanned: list[str] = []
    deps: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    target_names = {
        "requirements.txt",
        "requirements-dev.txt",
        "pyproject.toml",
        "pipfile",
        "package.json",
        "package-lock.json",
        "go.mod",
    }

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            low = fname.lower()
            if low not in target_names:
                continue
            fpath = Path(dirpath) / fname
            rel_path = fpath.relative_to(root).as_posix()
            try:
                if fpath.stat().st_size > 2_000_000:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            manifests_scanned.append(rel_path)
            parsed: list[dict[str, Any]] = []
            if low in ("requirements.txt", "requirements-dev.txt", "pyproject.toml", "pipfile"):
                parsed = _parse_requirements_lines(content, rel_path)
            elif low == "package.json":
                parsed = _parse_package_json(content, rel_path)
            elif low == "package-lock.json":
                parsed = _parse_package_lock(content, rel_path)
            elif low == "go.mod":
                parsed = _parse_go_mod(content, rel_path)

            for item in parsed:
                key = (item["name"].lower(), item["manifest_file"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    deps.append(item)

    summary = {"pqc_ready": 0, "hybrid_capable": 0, "classical_only": 0, "deprecated_unsafe": 0}
    for d in deps:
        st = d["pqc_status"]
        if st in summary:
            summary[st] += 1

    order = {"deprecated_unsafe": 0, "classical_only": 1, "hybrid_capable": 2, "pqc_ready": 3}
    deps.sort(key=lambda d: (order.get(d["pqc_status"], 9), d["name"]))

    return {
        "scan_id": scan_id,
        "manifests_scanned": sorted(manifests_scanned),
        "total_crypto_deps": len(deps),
        "summary": summary,
        "dependencies": deps,
    }
