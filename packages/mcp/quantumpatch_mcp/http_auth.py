"""API-key authentication middleware and backend verifier for streamable HTTP MCP mode.

Security model:
- Streamable HTTP mode requires a QuantumPatch API key (``X-API-Key: qp_...`` or
  ``Authorization: Bearer qp_...``) verified against the QuantumPatch backend's
  ``GET /api/orgs/current`` endpoint (which checks key hash, revocation, and expiration).
- Verification fails closed: missing, malformed, unknown, revoked, or expired keys return
  HTTP 401, and an unreachable or misconfigured backend returns HTTP 503 / 401.
- Unauthenticated HTTP mode is refused unless ``--allow-unauthenticated-local`` is
  explicitly enabled AND the bind host is a loopback interface.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Any, Callable, Protocol
from urllib.parse import urlparse

import httpx2

API_KEY_PREFIX = "qp_"
LOOPBACK_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}
DEFAULT_VERIFY_PATH = "/api/orgs/current"


def is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]")
    if cleaned in LOOPBACK_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def validate_http_config(
    *,
    host: str,
    backend_url: str,
    allow_unauthenticated_local: bool,
) -> str:
    """Validate streamable HTTP security configuration and return normalized backend_url."""
    normalized_url = backend_url.strip().rstrip("/")
    if allow_unauthenticated_local:
        if not is_loopback_host(host):
            raise ValueError(
                f"--allow-unauthenticated-local is only allowed on loopback hosts "
                f"(127.0.0.1, localhost, ::1), got host {host!r}."
            )
        return normalized_url

    if not normalized_url:
        raise ValueError(
            "Streamable HTTP transport requires --backend-url (or QP_BACKEND_URL) for "
            "API key authentication. For local-only development without auth, pass "
            "--allow-unauthenticated-local on a loopback host."
        )

    parsed = urlparse(normalized_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid --backend-url {backend_url!r}: expected http:// or https:// URL.")
    return normalized_url


@dataclass(frozen=True)
class APIKeyPrincipal:
    org_id: str
    role: str
    actor_id: str


class AuthFailure(Exception):
    def __init__(self, status_code: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.code = code
        self.detail = detail


class APIKeyVerifier(Protocol):
    async def verify(self, raw_key: str) -> APIKeyPrincipal: ...

    async def aclose(self) -> None: ...


def extract_api_key_from_headers(headers: list[tuple[bytes, bytes]]) -> str:
    """Extract a QuantumPatch API key (qp_...) from ASGI headers or raise AuthFailure."""
    header_map: dict[str, str] = {}
    for raw_name, raw_val in headers:
        name = raw_name.decode("latin-1").lower()
        if name in ("x-api-key", "authorization") and name not in header_map:
            header_map[name] = raw_val.decode("latin-1").strip()

    x_api_key = header_map.get("x-api-key", "")
    if x_api_key:
        if not x_api_key.startswith(API_KEY_PREFIX):
            raise AuthFailure(401, "INVALID_API_KEY", "Invalid API key format; expected a qp_... key.")
        return x_api_key

    auth_header = header_map.get("authorization", "")
    if auth_header:
        if not auth_header.lower().startswith("bearer "):
            raise AuthFailure(401, "INVALID_API_KEY", "Unsupported Authorization scheme; use X-API-Key or Bearer qp_...")
        token = auth_header[7:].strip()
        if not token.startswith(API_KEY_PREFIX):
            raise AuthFailure(401, "INVALID_API_KEY", "Unsupported bearer token; use a QuantumPatch API key (qp_...).")
        return token

    raise AuthFailure(401, "MISSING_API_KEY", "Missing API key; provide X-API-Key: qp_... or Authorization: Bearer qp_...")


class BackendAPIKeyVerifier:
    """Validates QuantumPatch API keys against the backend's ``GET /api/orgs/current`` endpoint."""

    def __init__(
        self,
        backend_url: str,
        *,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        verify_path: str = DEFAULT_VERIFY_PATH,
    ) -> None:
        self._backend_url = backend_url.rstrip("/")
        self._verify_url = f"{self._backend_url}{verify_path}"
        self._owns_client = client is None
        self._client = client or httpx2.AsyncClient(timeout=timeout_seconds, follow_redirects=False)

    async def verify(self, raw_key: str) -> APIKeyPrincipal:
        if not raw_key or not raw_key.startswith(API_KEY_PREFIX):
            raise AuthFailure(401, "INVALID_API_KEY", "Invalid API key format; expected a qp_... key.")

        try:
            response = await self._client.get(
                self._verify_url,
                headers={"X-API-Key": raw_key, "Accept": "application/json"},
            )
        except httpx2.HTTPError as exc:
            raise AuthFailure(
                503,
                "AUTH_BACKEND_UNAVAILABLE",
                "Unable to reach QuantumPatch backend to verify API key.",
            ) from exc

        if response.status_code in (401, 403):
            raise AuthFailure(401, "INVALID_API_KEY", "Invalid, expired or revoked API key.")

        if response.status_code != 200:
            raise AuthFailure(
                503,
                "AUTH_BACKEND_ERROR",
                f"QuantumPatch backend returned HTTP {response.status_code} during key verification.",
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise AuthFailure(503, "AUTH_BACKEND_ERROR", "Malformed response from QuantumPatch backend.") from exc

        if not isinstance(payload, dict):
            raise AuthFailure(503, "AUTH_BACKEND_ERROR", "Unexpected response shape from QuantumPatch backend.")

        # Defence in depth: confirm the backend authenticated this request via an API key,
        # not anonymous dev mode or another auth method.
        actor = payload.get("actor")
        org = payload.get("organization")
        if (
            not isinstance(actor, dict)
            or actor.get("auth_method") != "api_key"
            or not isinstance(org, dict)
            or not org.get("id")
        ):
            raise AuthFailure(401, "INVALID_API_KEY", "Backend did not confirm API key authentication.")

        return APIKeyPrincipal(
            org_id=str(org["id"]),
            role=str(actor.get("role") or ""),
            actor_id=str(actor.get("actor_id") or ""),
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()


class APIKeyAuthMiddleware:
    """Pure ASGI middleware enforcing QuantumPatch API-key auth without buffering SSE streams."""

    def __init__(
        self,
        app: Callable[..., Any],
        verifier: APIKeyVerifier,
        *,
        public_paths: frozenset[str] = frozenset({"/healthz"}),
    ) -> None:
        self._app = app
        self._verifier = verifier
        self._public_paths = public_paths

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            async def _wrapped_send(message: dict[str, Any]) -> None:
                if message.get("type") == "lifespan.shutdown.complete":
                    await self._verifier.aclose()
                await send(message)

            await self._app(scope, receive, _wrapped_send)
            return

        if scope_type != "http":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = str(scope.get("method", "")).upper()
        if path in self._public_paths and method == "GET":
            await self._app(scope, receive, send)
            return

        try:
            raw_key = extract_api_key_from_headers(scope.get("headers") or [])
            principal = await self._verifier.verify(raw_key)
        except AuthFailure as exc:
            await self._send_json_error(send, exc)
            return

        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["qp_auth"] = principal

        await self._app(scope, receive, send)

    @staticmethod
    async def _send_json_error(send: Callable[..., Any], exc: AuthFailure) -> None:
        body = json.dumps({"detail": exc.detail, "code": exc.code}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"cache-control", b"no-store"),
        ]
        if exc.status_code == 401:
            headers.append((b"www-authenticate", b'Bearer realm="quantumpatch"'))
        await send({"type": "http.response.start", "status": exc.status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body})
