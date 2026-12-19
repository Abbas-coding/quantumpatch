"""Manifest and cryptographic dependency auditing (scanner/dep_audit.py, scanner/manifests.py)."""

from __future__ import annotations

from pathlib import Path

from quantumpatch_engine.scanner.dep_audit import audit_repo_dependencies
from quantumpatch_engine.scanner.manifests import read_manifests


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def test_rust_cargo_toml_and_lockfile(tmp_path: Path) -> None:
    _write(tmp_path, {
        "Cargo.toml": """
[package]
name = "demo"
version = "0.1.0"

[dependencies]
rustls = "0.23.5"
rsa = { version = "0.9.6" }
md-5 = "0.10.6"
ml-kem = "0.2.1"
string-utils = "1.0.0"
description-parser = "0.3.0"
universal-router = "2.0.0"
""",
        "Cargo.lock": """
[[package]]
name = "sha-1"
version = "0.10.1"

[[package]]
name = "ed25519-dalek"
version = "2.1.1"

[[package]]
name = "ringbuffer"
version = "0.15.0"
""",
    })
    res = audit_repo_dependencies("s1", str(tmp_path))
    by_name = {d["name"]: d for d in res["dependencies"]}
    assert by_name["ml-kem"]["pqc_status"] == "pqc_ready"
    assert by_name["rustls"]["pqc_status"] == "hybrid_capable"
    assert by_name["rsa"]["pqc_status"] == "classical_only"
    assert by_name["ed25519-dalek"]["pqc_status"] == "classical_only"
    assert by_name["md-5"]["pqc_status"] == "deprecated_unsafe"
    assert by_name["sha-1"]["pqc_status"] == "deprecated_unsafe"
    # No substring collisions!
    assert "string-utils" not in by_name
    assert "description-parser" not in by_name
    assert "universal-router" not in by_name
    assert "ringbuffer" not in by_name

    manifests = read_manifests(tmp_path)
    assert "Cargo.toml" in manifests and any("rustls" in ln for ln in manifests["Cargo.toml"])


def test_swift_package_manifest_and_resolved(tmp_path: Path) -> None:
    _write(tmp_path, {
        "Package.swift": """
// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "App",
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.2.0"),
        .package(url: "https://github.com/vapor/jwt-kit.git", from: "4.13.0"),
        .package(url: "https://github.com/krzyzanowskim/CryptoSwift.git", exact: "1.8.1"),
    ]
)
""",
        "Package.resolved": """
{
  "pins": [
    {
      "identity": "swift-nio-ssl",
      "location": "https://github.com/apple/swift-nio-ssl.git",
      "state": { "version": "2.26.0" }
    }
  ],
  "version": 2
}
""",
    })
    res = audit_repo_dependencies("s2", str(tmp_path))
    by_name = {d["name"].lower(): d for d in res["dependencies"]}
    assert by_name["swift-crypto"]["pqc_status"] == "hybrid_capable"
    assert by_name["swift-nio-ssl"]["pqc_status"] == "hybrid_capable"
    assert by_name["jwt-kit"]["pqc_status"] == "classical_only"
    assert by_name["cryptoswift"]["pqc_status"] == "classical_only"

    manifests = read_manifests(tmp_path)
    assert "Package.swift" in manifests and any("swift-crypto" in ln for ln in manifests["Package.swift"])


def test_dotnet_maven_gradle_and_pyproject(tmp_path: Path) -> None:
    _write(tmp_path, {
        "App/App.csproj": """
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />
    <PackageReference Include="Microsoft.IdentityModel.Tokens" Version="7.5.0" />
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>
""",
        "pom.xml": """
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>1.79</version>
    </dependency>
    <dependency>
      <groupId>com.auth0</groupId>
      <artifactId>java-jwt</artifactId>
      <version>4.4.0</version>
    </dependency>
  </dependencies>
</project>
""",
        "svc/build.gradle.kts": """
dependencies {
    implementation("io.jsonwebtoken:jjwt-api:0.12.5")
    implementation("com.nimbusds:nimbus-jose-jwt:9.37.3")
}
""",
        "pyproject.toml": """
[project]
name = "pyapp"
dependencies = [
    "cryptography>=43.0.0",
    "PyJWT>=2.8.0",
    "fastapi>=0.110.0",
]
""",
    })
    res = audit_repo_dependencies("s3", str(tmp_path))
    by_name = {d["name"].lower(): d for d in res["dependencies"]}
    assert by_name["bouncycastle.cryptography"]["pqc_status"] == "hybrid_capable"
    assert by_name["microsoft.identitymodel.tokens"]["pqc_status"] == "classical_only"
    assert by_name["org.bouncycastle:bcprov-jdk18on"]["pqc_status"] == "hybrid_capable"
    assert by_name["com.auth0:java-jwt"]["pqc_status"] == "classical_only"
    assert by_name["io.jsonwebtoken:jjwt-api"]["pqc_status"] == "classical_only"
    assert by_name["com.nimbusds:nimbus-jose-jwt"]["pqc_status"] == "classical_only"
    assert by_name["cryptography"]["pqc_status"] == "hybrid_capable"
    assert by_name["pyjwt"]["pqc_status"] == "classical_only"
    assert "newtonsoft.json" not in by_name and "fastapi" not in by_name

    manifests = read_manifests(tmp_path)
    assert "App/App.csproj" in manifests and "svc/build.gradle.kts" in manifests
