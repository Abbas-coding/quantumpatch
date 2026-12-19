"""Structured config parsers: nginx, Terraform (HCL), and Kubernetes / Helm YAML."""

from __future__ import annotations

from quantumpatch_engine.scanner.engine import scan_text


def hits(src: str, path: str):
    return {(c.line_start, c.algorithm): c for c in scan_text(path, src) if not c.likely_noise}


def found(src: str, path: str) -> set[tuple[int, str]]:
    return set(hits(src, path))


def ast_found(src: str, path: str) -> set[tuple[int, str]]:
    return {k for k, c in hits(src, path).items() if c.detector == "ast"}


# --------------------------------------------------------------------------- nginx

def test_nginx_protocols_ciphers_curves_and_safe_exclusions() -> None:
    src = """server {
    # ssl_protocols SSLv3;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_protocols TLSv1.2;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'HIGH:!aNULL:!MD5:!RC4:!3DES:!DES';
    ssl_ciphers 'RC4-SHA:DES-CBC3-SHA';
    ssl_ecdh_curve prime256v1;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
    ssl_dhparam /etc/nginx/dhparam.pem;
}
"""
    got = ast_found(src, "nginx.conf")
    assert {
        (3, "TLS-Legacy"), (4, "TLS-1.2"),
        (7, "RC4"), (7, "3DES"),
        (8, "ECDH"), (10, "DH"),
    } <= got
    # Safe lines must have ZERO non-noise hits (even from regex fallback!)
    all_shown = found(src, "nginx.conf")
    assert not {k for k in all_shown if k[0] == 2}  # comment
    assert not {k for k in all_shown if k[0] == 5}  # TLSv1.2 TLSv1.3
    assert not {k for k in all_shown if k[0] == 6}  # negated !RC4:!MD5:!3DES
    assert not {k for k in all_shown if k[0] == 9}  # hybrid X25519MLKEM768


def test_nginx_multiline_directive() -> None:
    src = """server {
    ssl_protocols
        TLSv1.1
        TLSv1.2;
}
"""
    assert (2, "TLS-Legacy") in ast_found(src, "site.conf")


# --------------------------------------------------------------------------- Terraform / HCL

def test_terraform_tls_policies_kms_and_keys() -> None:
    src = """# ssl_policy = "ELBSecurityPolicy-2016-08"
/* minimum_protocol_version = "TLSv1" */
resource "aws_lb_listener" "legacy" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "aws_lb_listener" "tls12_only" {
  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"
}
resource "aws_lb_listener" "modern" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.1_2016"
  }
}
resource "azurerm_storage_account" "safe" {
  min_tls_version = "TLS1_2"
}
resource "azurerm_storage_account" "bad" {
  min_tls_version = "TLS1_0"
}
resource "aws_kms_key" "sign" {
  customer_master_key_spec = "RSA_2048"
}
resource "tls_private_key" "ec" {
  algorithm = "ECDSA"
}
resource "google_kms_crypto_key" "gcp" {
  version_template {
    algorithm = "RSA_SIGN_PSS_2048_SHA256"
  }
}
resource "azurerm_key_vault_key" "kv" {
  key_type = "RSA-HSM"
}
resource "google_compute_ssl_policy" "custom" {
  custom_features = [
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
  ]
}
"""
    got = ast_found(src, "infra/main.tf")
    assert {
        (4, "TLS-Legacy"), (7, "TLS-1.2"),
        (14, "TLS-Legacy"), (21, "TLS-Legacy"),
        (24, "RSA"), (27, "ECDSA"), (31, "RSA-Signature"),
        (35, "RSA"), (39, "3DES"),
    } <= got
    all_shown = found(src, "infra/main.tf")
    assert not {k for k in all_shown if k[0] in {1, 2}}  # comments
    assert not {k for k in all_shown if k[0] == 10}      # safe TLS13 ELB policy
    assert not {k for k in all_shown if k[0] == 18}      # safe TLS1_2 minimum floor


# --------------------------------------------------------------------------- Kubernetes & Helm YAML

def test_k8s_cert_manager_ingress_traefik_and_helm() -> None:
    src = """apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: web-cert
spec:
  privateKey:
    algorithm: RSA
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1 TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ciphers: "HIGH:!RC4:!MD5:!3DES"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: nginx-safe
data:
  ssl-protocols: "TLSv1.2 TLSv1.3"
  ssl-ciphers: "RC4-SHA:HIGH"
---
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: tls-opts
spec:
  minVersion: VersionTLS11
  maxVersion: VersionTLS12
  cipherSuites:
    - TLS_RSA_WITH_RC4_128_SHA
"""
    got = ast_found(src, "k8s/manifests.yaml")
    assert {
        (7, "RSA"), (14, "TLS-Legacy"), (23, "RC4"),
        (30, "TLS-Legacy"), (31, "TLS-1.2"), (33, "RC4"),
    } <= got
    all_shown = found(src, "k8s/manifests.yaml")
    assert not {k for k in all_shown if k[0] == 15}  # negated !RC4:!MD5:!3DES
    assert not {k for k in all_shown if k[0] == 22}  # safe TLSv1.2 TLSv1.3


def test_helm_template_parsed_gracefully() -> None:
    helm = """apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: {{ include "app.fullname" . }}
{{- if .Values.tls.enabled }}
spec:
  privateKey:
    algorithm: ECDSA
{{- end }}
"""
    assert (8, "ECDSA") in ast_found(helm, "charts/app/templates/cert.yaml")


def test_non_k8s_yaml_does_not_trigger_k8s_parser() -> None:
    ci = """name: CI
on: [push]
jobs:
  build:
    steps:
      - name: Check
        env:
          minVersion: VersionTLS10
          algorithm: RSA
"""
    assert ast_found(ci, ".github/workflows/ci.yml") == set()
