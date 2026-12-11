"""
api/main.py
-----------
Reusable FastAPI application entry point with default authentication
standards derived from enterprise-rag-pgvector-rbac.

Mounts all versioned routers under /api/v1 and wires the standard
get_current_user dependency onto every protected route.

To use as a starting point for a new service:
  1. Copy this directory into your service as `app/`.
  2. Replace api/routers/items.py with your domain routers.
  3. Set REQUIRE_GOOGLE_AUTH=true in production .env.
  4. Configure GOOGLE_CLIENT_ID / OIDC_CLIENT_ID and (optionally)
     OIDC_ISSUER / OIDC_JWKS_URI for your IdP.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.auth_deps import bearer_scheme  # noqa: F401  (registered for OpenAPI)
from api.routers import items as items_router

app = FastAPI(
    title="API Template (Default Auth Standard)",
    version="1.0.0",
    description=(
        "Reusable FastAPI service template with Google OAuth / Firebase "
        "ID-token Bearer authentication, strict Pydantic v2 schemas "
        '(extra="forbid"), and fail-closed role-based access control.'
    ),
)

# CORS — tighten allow_origins for production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", tags=["health"])
async def health():
    """Liveness / readiness probe. No authentication required."""
    return {"status": "healthy"}


# Mount versioned routers.
app.include_router(items_router.router, prefix="/api/v1")
