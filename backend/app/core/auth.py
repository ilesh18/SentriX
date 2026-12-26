from __future__ import annotations

import os
from enum import Enum
from typing import Callable

from fastapi import Depends, Header, HTTPException, status
from pydantic import BaseModel


class Role(str, Enum):
    ADMINISTRATOR = "Administrator"
    SECURITY_ANALYST = "Security Analyst"
    VIEWER = "Viewer"


_ROLE_HIERARCHY: dict[Role, int] = {
    Role.VIEWER: 1,
    Role.SECURITY_ANALYST: 2,
    Role.ADMINISTRATOR: 3,
}


class AuthContext(BaseModel):
    actor: str
    role: Role
    authenticated: bool


def _is_auth_enabled() -> bool:
    return os.getenv("AUTH_ENABLED", "false").strip().lower() in {"1", "true", "yes"}


def _resolve_role_from_token(token: str) -> Role | None:
    admin_token = os.getenv("SENTRIX_ADMIN_TOKEN", "").strip()
    analyst_token = os.getenv("SENTRIX_ANALYST_TOKEN", "").strip()
    viewer_token = os.getenv("SENTRIX_VIEWER_TOKEN", "").strip()

    if admin_token and token == admin_token:
        return Role.ADMINISTRATOR
    if analyst_token and token == analyst_token:
        return Role.SECURITY_ANALYST
    if viewer_token and token == viewer_token:
        return Role.VIEWER
    return None


def get_current_auth(
    authorization: str | None = Header(default=None),
) -> AuthContext:
    if not _is_auth_enabled():
        return AuthContext(
            actor="local-dev",
            role=Role.ADMINISTRATOR,
            authenticated=False,
        )

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token.",
        )

    token = authorization.removeprefix("Bearer ").strip()
    role = _resolve_role_from_token(token)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid authentication token.",
        )

    return AuthContext(
        actor=f"token:{role.value.lower().replace(' ', '_')}",
        role=role,
        authenticated=True,
    )


def require_role(minimum_role: Role) -> Callable[[AuthContext], AuthContext]:
    """FastAPI dependency enforcing minimum RBAC role when AUTH_ENABLED=true."""

    def _dependency(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
        if _ROLE_HIERARCHY[auth.role] < _ROLE_HIERARCHY[minimum_role]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {minimum_role.value} role or higher.",
            )
        return auth

    return _dependency
