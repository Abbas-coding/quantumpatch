"""Role -> permission table. Routes ask for a permission, never for a list of roles.

| Permission       | owner | admin | developer | viewer |
|------------------|:-----:|:-----:|:---------:|:------:|
| org:read         |   x   |   x   |     x     |   x    |  view scans, findings, reports
| scans:run        |   x   |   x   |     x     |        |  run scans/fixes, open PRs, suppress, probe TLS
| repos:manage     |   x   |   x   |           |        |  onboard/remove repositories
| tls:manage       |   x   |   x   |           |        |  add/remove monitored TLS endpoints
| api_keys:manage  |   x   |   x   |           |        |
| llm:manage       |   x   |   x   |           |        |  AI providers and their keys (BYOK)
| members:manage   |   x   |   x   |           |        |  invite, change roles, remove members
| orgs:create      |   x   |   x   |           |        |
| org:manage       |   x   |       |           |        |  plan, AI budget and organization settings
"""

from __future__ import annotations

ROLES = ("owner", "admin", "developer", "viewer")

_VIEWER = {"org:read"}
_DEVELOPER = _VIEWER | {"scans:run"}
_ADMIN = _DEVELOPER | {"repos:manage", "tls:manage", "api_keys:manage", "llm:manage", "members:manage",
                      "orgs:create"}
_OWNER = _ADMIN | {"org:manage"}

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": frozenset(_OWNER),
    "admin": frozenset(_ADMIN),
    "developer": frozenset(_DEVELOPER),
    "viewer": frozenset(_VIEWER),
}

ALL_PERMISSIONS = frozenset(_OWNER)


def has_permission(role: str, permission: str) -> bool:
    if permission not in ALL_PERMISSIONS:
        raise ValueError(f"Unknown permission: {permission}")  # catches typos in route definitions
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def can_grant(holder_role: str, granted_role: str) -> bool:
    """Nobody hands out more power than they have (API keys now; invites and role changes too)."""
    if holder_role not in ROLES or granted_role not in ROLES:
        return False
    return ROLES.index(granted_role) >= ROLES.index(holder_role)  # ROLES runs from most to least powerful
