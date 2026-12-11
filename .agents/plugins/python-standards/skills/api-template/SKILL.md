---
name: api-template
description: Reusable FastAPI API template with default Google OAuth / Firebase Bearer authentication, strict Pydantic v2 schemas (extra="forbid"), and fail-closed RBAC — derived from enterprise-rag-pgvector-rbac's app/auth/ layer.
---

# Reusable FastAPI API Template with Default Authentication Standard

**Source pattern:** `enterprise-rag-pgvector-rbac/app/auth/` + `app/main.py` (auth dependency + `UserIdentity` + `extra="forbid"` schemas).

**Where it lives:** `.agents/plugins/python-standards/skills/api-template/`

**What it gives you:** A drop-in FastAPI package (`api/`) plus tests (`tests/`) that coding agents can copy into any new Python service to immediately get:

1. **Bearer-token auth via Google/Firebase JWKS (RS256)** — `Authorization: Bearer <id_token>`
2. **Strict `UserIdentity` schema** — `extra="forbid"` so unknown JWT claims never reach RBAC paths
3. **`get_current_user` FastAPI dependency** — `Depends(get_current_user)` on any route; fail-closed when `REQUIRE_GOOGLE_AUTH=true`, permissive anonymous fallback in local dev
4. **Role extraction** — `app_roles` Firebase custom claim (with fallbacks), intersected with `KNOWN_ROLES`
5. **Per-route RBAC example** — `list_items`, `create_item`, `get_item`, `delete_item` with role-gated access
6. **Offline tests** — local RSA-signed JWTs with mocked JWKS; no network, no real Google tokens

## When to use this template

Trigger on any of these phrases or intents:

- "create a new FastAPI service"
- "add authentication to my API"
- "protect an endpoint with Bearer token"
- "default auth standard for FastAPI"
- "Google OAuth ID token authentication FastAPI"
- "Firebase ID token Bearer auth"
- "reusable API template with auth"
- "FastAPI `Depends(get_current_user)` pattern"
- "Pydantic `extra=forbid` auth schema"

## How a coding agent should use this template

### Step 1 — Scaffold the package into your service (automatic)

A coding agent scaffolds the template by copying the `api/`, `tests/`, and `pyproject.toml` from this template into the target service — no manual copy-paste required. The agent reads the template files from `.agents/plugins/python-standards/skills/api-template/` and writes them into the service:

```
your-service/
  app/
    api/
      __init__.py
      auth_deps.py
      main.py
      routers/
        __init__.py
        items.py          # your domain router, copy the pattern
  tests/
    test_api_auth.py      # copy and adapt the template test
  pyproject.toml          # copy the [project] + [tool.ruff] + [tool.pytest] sections
```

The `PostToolUse` hook in `hooks.json` then **automatically executes** Ruff lint and pytest on every subsequent write/edit of `api/auth_deps.py`, `api/main.py`, `api/routers/items.py`, or `tests/test_api_auth_template.py`.

### Step 2 — Add auth to every route that needs it

In each router, import the dependency and add it as a parameter:

```python
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict

from api.auth_deps import UserIdentity, get_current_user

router = APIRouter(prefix="/your-resource", tags=["your-resource"])


class YourRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


@router.post("")
async def create_your_resource(
    payload: YourRequest,
    user: UserIdentity = Depends(get_current_user),   # <-- auth enforced here
):
    # user.sub, user.email, user.roles are available
    ...
```

Every route with `user: UserIdentity = Depends(get_current_user)` requires a valid
`Authorization: Bearer <id_token>` header. Missing or invalid tokens return 401.

### Step 3 — Configure production auth

Set these environment variables:

| Variable | Purpose | Example |
|---|---|---|
| `REQUIRE_GOOGLE_AUTH` | `true` = fail-closed (no anonymous fallback) | `true` |
| `GOOGLE_CLIENT_ID` / `OIDC_CLIENT_ID` | Expected `aud` claim | `...apps.googleusercontent.com` |
| `OIDC_ISSUER` / `ENTERPRISE_OIDC_ISSUER` | Custom IdP issuer (optional) | `https://accounts.google.com` |
| `OIDC_JWKS_URI` / `ENTERPRISE_JWKS_URI` | Custom JWKS endpoint (optional) | `https://.../.well-known/jwks.json` |

### Step 4 — Run the tests (auto-executed by plugin hook)

The `python-standards` plugin's `PostToolUse` hook (`hooks.json`) **automatically executes** the API template tests whenever any template file is written or edited:

- `api/auth_deps.py`
- `api/main.py`
- `api/routers/items.py`
- `tests/test_api_auth_template.py`

So a coding agent does **not** need to run them manually — the hook runs:

```powershell
uv run --with pytest python -m pytest tests/test_api_auth_template.py -q
```

You can also run them manually to verify:

```powershell
# From your service root
uv run --with pytest python -m pytest tests/ -q
# or
python -m pytest tests/ -q
```

### Step 5 — Lint (also auto-executed by plugin hook)

```powershell
uv run --with ruff python -m ruff check --select E,W,F,I,B,S app/ tests/
```

### Step 6 — Developer workflow: using a coding agent to create a new secured API

When a developer wants a coding agent to create a new secured API following this template:

**1. Point the agent at the template**

> "Use the `api-template` skill at `.agents/plugins/python-standards/skills/api-template/` to scaffold a new secured FastAPI API in my service."

The agent reads `SKILL.md` trigger phrases ("create a new FastAPI service", "add authentication to my API", "Google OAuth ID token authentication FastAPI", etc.) and applies the template.

**2. What the agent does automatically**

| Step | Action |
|------|--------|
| Scaffold | Copies `api/`, `tests/`, `pyproject.toml` into the target service |
| Configure auth | Sets `REQUIRE_GOOGLE_AUTH`, `GOOGLE_CLIENT_ID`, `OIDC_ISSUER`, etc. |
| Add routes | Adds domain routers with `user: UserIdentity = Depends(get_current_user)` on every protected route |
| Run lint | `ruff check --select E,W,F,I,B,S app/ tests/` (via `PostToolUse` hook) |
| Run tests | `pytest tests/test_api_auth_template.py -q` (via `PostToolUse` hook) |

The agent does **not** run lint or tests manually — the plugin's `PostToolUse` hook fires automatically on every file write/edit.

**3. What the developer verifies**

- Template files exist: `app/api/auth_deps.py`, `app/api/main.py`, `app/api/routers/items.py`, `tests/test_api_auth_template.py`, `pyproject.toml`
- Tests pass: `pytest` shows all tests green
- Lint clean: `ruff check --select E,W,F,I,B,S app/ tests/` returns exit code 0
- Environment variables set: `GOOGLE_CLIENT_ID` / `OIDC_CLIENT_ID` and `REQUIRE_GOOGLE_AUTH=true` (production)

**4. Example: agent adds a new `/documents` route**

```python
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict

from api.auth_deps import UserIdentity, get_current_user

router = APIRouter(prefix="/documents", tags=["documents"])


class DocumentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str
    allowed_roles: list[str] | None = None


@router.post("")
async def create_document(
    payload: DocumentCreate,
    user: UserIdentity = Depends(get_current_user),  # auth enforced automatically
):
    ...
```

The `PostToolUse` hook automatically runs Ruff and pytest on this new file — no manual steps needed.

## What the template enforces (non-negotiable standards)

| Standard | Where it's enforced |
|---|---|
| Bearer `Authorization: Bearer <id_token>` | `api/auth_deps.py::bearer_scheme` |
| Google/Firebase JWKS RS256 verification | `api/auth_deps.py::_verify_bearer_token` |
| `extra="forbid"` on all request/response models | `api/auth_deps.py::UserIdentity`, `api/routers/items.py::Item` |
| Fail-closed when `REQUIRE_GOOGLE_AUTH=true` | `api/auth_deps.py::get_current_user` |
| Roles intersected with `KNOWN_ROLES` | `api/auth_deps.py::extract_roles` |
| `WWW-Authenticate: Bearer` on 401 responses | `api/auth_deps.py::get_current_user` |
| Per-route `Depends(get_current_user)` | `api/routers/items.py` |

## Files in this template

| File | Purpose |
|---|---|
| `api/__init__.py` | Package marker |
| `api/auth_deps.py` | Bearer scheme, `UserIdentity`, `get_current_user`, `extract_roles`, JWKS verifier |
| `api/main.py` | FastAPI app with `/health` and mounted versioned routers |
| `api/routers/__init__.py` | Package marker |
| `api/routers/items.py` | Example router showing auth + RBAC on every route |
| `pyproject.toml` | Dependencies, ruff + pytest config |
| `tests/test_api_auth_template.py` | Offline tests (local RSA JWTs, mocked JWKS) |

## Related skills & rules

- `python-project-template` — `pyproject.toml`, `schema.sql`, `README.md` templates
- `zero-trust-rbac-coding` — in-database RBAC pre-filtering patterns
- `fastapi-async-architecture` — FastAPI route engineering, async pooling, Pydantic schemas
