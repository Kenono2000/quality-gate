"""
api/auth_deps.py
----------------
Reusable FastAPI authentication dependencies derived from
enterprise-rag-pgvector-rbac's app/auth/ layer.

Provides:
  - HTTPBearer scheme (auto_error=False so missing credentials are handled
    explicitly with a clear 401 instead of FastAPI's opaque 403).
  - get_current_user() dependency: verifies a Google / Firebase ID token
    (RS256 via JWKS) from the Authorization: Bearer header, maps caller
    roles, and returns a strict UserIdentity.
  - Local-dev fallback: when REQUIRE_GOOGLE_AUTH != "true" and no token is
    present, returns an anonymous identity with empty roles (fail-open for
    dev, fail-closed when REQUIRE_GOOGLE_AUTH=true).

Copy this module into your FastAPI app as `app/auth_deps.py` (or adapt the
package path) and add `user: UserIdentity = Depends(get_current_user)` to
any route that requires authentication.
"""

from __future__ import annotations

import logging
import os
from typing import List, Optional

import jwt  # PyJWT
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError, PyJWKClient
from pydantic import BaseModel, ConfigDict

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Security scheme
# ---------------------------------------------------------------------------

bearer_scheme = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------------------
# Identity schema (strict: extra="forbid" so no unknown claims reach RBAC)
# ---------------------------------------------------------------------------

class UserIdentity(BaseModel):
    """
    Strictly validated caller identity extracted from a verified JWT payload.

    `extra="forbid"` ensures malformed or over-privileged claims cannot
    leak into downstream RBAC retrieval paths.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    sub: str
    email: Optional[str] = None
    roles: List[str] = []


# ---------------------------------------------------------------------------
# Role extraction (mirrors enterprise-rag-pgvector-rbac's role_mapper logic)
# ---------------------------------------------------------------------------

KNOWN_ROLES = frozenset(
    ["finance_executive", "compliance_auditor", "hr_manager", "executive", "engineer", "disciple"]
)


def extract_roles(payload: dict) -> List[str]:
    """
    Extract and normalize application roles from a verified JWT payload.

    Prefers the ``app_roles`` Firebase custom claim, then falls back through
    common OIDC claim names. Roles are lowercased, stripped, deduplicated,
    and intersected with KNOWN_ROLES so only recognized roles reach RBAC.
    """
    raw = (
        payload.get("app_roles")
        or payload.get("roles")
        or payload.get("groups")
        or payload.get("custom:roles")
        or payload.get("custom_roles")
        or []
    )

    if raw is None:
        return []
    if isinstance(raw, str):
        items = [item.strip() for item in raw.split(",")]
    elif isinstance(raw, (list, tuple, set)):
        items = [str(item).strip() for item in raw]
    else:
        return []

    normalized = {item.lower() for item in items if item}
    return sorted(normalized & KNOWN_ROLES)


# ---------------------------------------------------------------------------
# Auth dependency
# ---------------------------------------------------------------------------

async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> UserIdentity:
    """
    Resolve the caller's identity and application roles via Bearer token.

    Path 1 — Bearer token present: verify against Google/Firebase JWKS
    (RS256) and extract roles from the verified payload.
    Path 2 — No credentials:
      - If REQUIRE_GOOGLE_AUTH=true → 401 Unauthorized (fail-closed prod).
      - Otherwise → anonymous identity with empty roles (permissive local dev).
    """
    require_google = os.getenv("REQUIRE_GOOGLE_AUTH", "false").lower() == "true"

    # --- Path 1: Bearer token ---
    if credentials and credentials.credentials:
        try:
            payload = _verify_bearer_token(credentials.credentials)
        except Exception as exc:
            logger.warning("Token verification failed: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired ID token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        roles = extract_roles(payload)
        return UserIdentity(
            sub=payload.get("sub", "anonymous"),
            email=payload.get("email"),
            roles=roles,
        )

    # --- Path 2: No credentials ---
    if require_google:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header with an ID token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    logger.debug("No auth credentials provided — using empty role list (local dev)")
    return UserIdentity(sub="anonymous", roles=[])


def _verify_bearer_token(token: str) -> dict:
    """
    Verify a Google / Firebase ID token (RS256) via public JWKS.

    This is a thin wrapper so consumers can swap in their own verifier
    (e.g. Azure AD, Okta, Keycloak) without changing route code.
    """
    audience = os.getenv("GOOGLE_CLIENT_ID") or os.getenv("OIDC_CLIENT_ID")
    if not audience:
        raise InvalidTokenError(
            "Audience is not set (GOOGLE_CLIENT_ID / OIDC_CLIENT_ID missing) — cannot verify token."
        )

    # Peek at issuer to select the correct JWKS endpoint (no signature verify).
    unverified = jwt.decode(token, options={"verify_signature": False}, algorithms=["RS256"])
    iss = unverified.get("iss", "")
    if not iss:
        raise InvalidTokenError("Token missing 'iss' claim")

    # Select JWKS URI
    custom_jwks = os.getenv("OIDC_JWKS_URI") or os.getenv("ENTERPRISE_JWKS_URI")
    custom_issuer = (
        os.getenv("OIDC_ISSUER") or os.getenv("ENTERPRISE_OIDC_ISSUER") or ""
    ).rstrip("/")

    if custom_jwks and (not custom_issuer or iss.rstrip("/") == custom_issuer):
        jwks_uri = custom_jwks
    elif "securetoken.google.com" in iss:
        jwks_uri = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
    elif iss.rstrip("/") in {"accounts.google.com", "https://accounts.google.com"}:
        jwks_uri = "https://www.googleapis.com/oauth2/v3/certs"
    elif custom_jwks:
        jwks_uri = custom_jwks
    else:
        jwks_uri = f"{iss.rstrip('/')}/.well-known/jwks.json"

    client = PyJWKClient(jwks_uri, cache_jwk_set=True, lifespan=86400)

    try:
        signing_key = client.get_signing_key_from_jwt(token)
    except Exception as exc:
        # Key may have been rotated; clear cache and retry once.
        logger.warning("JWKS key miss, refreshing cache: %s", exc)
        client.fetch_data()
        signing_key = client.get_signing_key_from_jwt(token)

    payload = jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=audience,
        leeway=60,
        options={"require": ["exp", "iat", "sub", "iss"]},
    )
    return payload
