"""GitHub App webhook verification, installation token exchange, and check-run publisher."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from typing import Any, Protocol

import httpx
import jwt


class VCSProvider(Protocol):
    def verify_webhook_signature(
        self, payload: bytes, signature_header: str | None, secret: str | None = None
    ) -> bool: ...

    def build_check_run_payload(
        self,
        head_sha: str,
        before_score: float | None,
        after_score: float | None,
        confirmed_count: int,
        tier1_count: int,
        scan_id: str,
    ) -> dict[str, Any]: ...


class GitHubAppProvider:
    """GitHub App integration supporting HMAC webhook validation, App JWTs, and Check Runs."""

    def __init__(
        self,
        app_id: str | None = None,
        private_key_pem: str | None = None,
        webhook_secret: str | None = None,
    ) -> None:
        self.app_id = (app_id or os.getenv("GITHUB_APP_ID", "")).strip()
        raw_key = private_key_pem or os.getenv("GITHUB_APP_PRIVATE_KEY", "")
        self.private_key_pem = raw_key.replace("\\n", "\n").strip()
        self.webhook_secret = (webhook_secret or os.getenv("GITHUB_WEBHOOK_SECRET", "")).strip()

    def verify_webhook_signature(
        self,
        payload: bytes,
        signature_header: str | None,
        secret: str | None = None,
    ) -> bool:
        """Verify GitHub's `X-Hub-Signature-256: sha256=...` HMAC header in constant time."""
        resolved_secret = (secret if secret is not None else self.webhook_secret).encode("utf-8")
        if not resolved_secret or not signature_header:
            return False
        if not signature_header.startswith("sha256="):
            return False
        expected = "sha256=" + hmac.new(resolved_secret, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_header.strip())

    def mint_app_jwt(self) -> str:
        """Create an RS256 GitHub App JWT (valid up to 10 minutes)."""
        if not self.app_id or not self.private_key_pem:
            raise ValueError("GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY are required to mint an App JWT.")
        now = int(time.time())
        payload = {
            "iat": now - 60,
            "exp": now + 540,
            "iss": self.app_id,
        }
        return jwt.encode(payload, self.private_key_pem, algorithm="RS256")

    async def get_installation_token(self, installation_id: int) -> str | None:
        """Exchange an installation ID for a short-lived repository clone/PR token."""
        if not (self.app_id and self.private_key_pem):
            fallback = os.getenv("GITHUB_BOT_TOKEN", "").strip()
            return fallback or None
        app_jwt = self.mint_app_jwt()
        headers = {
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        url = f"https://api.github.com/app/installations/{installation_id}/access_tokens"
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, headers=headers)
            resp.raise_for_status()
            return resp.json().get("token")

    def build_check_run_payload(
        self,
        head_sha: str,
        before_score: float | None,
        after_score: float | None,
        confirmed_count: int,
        tier1_count: int,
        scan_id: str,
    ) -> dict[str, Any]:
        """Build a GitHub Checks API payload summarizing QuantumPatch PQC findings."""
        eff_score = after_score if after_score is not None else (before_score or 0.0)
        conclusion = "action_required" if tier1_count > 0 else "success"
        return {
            "name": "QuantumPatch PQC Gate",
            "head_sha": head_sha,
            "status": "completed",
            "conclusion": conclusion,
            "output": {
                "title": f"PQC Readiness {eff_score:.1f}/100 ({confirmed_count} confirmed findings)",
                "summary": (
                    f"QuantumPatch scan `{scan_id}` found **{confirmed_count}** quantum-vulnerable "
                    f"findings (**{tier1_count}** Tier-1 auto-fixable)."
                ),
            },
        }

    async def publish_check_run(
        self,
        full_name: str,
        installation_id: int,
        payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Publish a completed Check Run to GitHub when credentials are configured."""
        token = await self.get_installation_token(installation_id)
        if not token:
            return None
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        url = f"https://api.github.com/repos/{full_name}/check-runs"
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            return resp.json()
