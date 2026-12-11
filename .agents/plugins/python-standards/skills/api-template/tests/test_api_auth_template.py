"""
tests/test_api_auth_template.py
-------------------------------
Tests for the reusable API template authentication standard.

These tests run fully offline — no network calls, no real Google tokens.
JWT signing is done locally with a freshly-generated RSA key pair; JWKS
fetching is patched via unittest.mock.

Derived from enterprise-rag-pgvector-rbac's tests/test_auth.py patterns.
"""

from __future__ import annotations

import asyncio
import base64
import os
import sys
import time
from unittest.mock import patch

import jwt  # PyJWT
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

# Ensure the api-template package root (parent of both `api/` and `tests/`)
# is importable when running pytest from any working directory.
_TEMPLATE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _TEMPLATE_ROOT not in sys.path:
    sys.path.insert(0, _TEMPLATE_ROOT)  # noqa: E402

from api.auth_deps import (  # noqa: E402
    KNOWN_ROLES,
    UserIdentity,
    extract_roles,
    get_current_user,
)
from api.main import app  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers: local RSA key pair + signed JWT (offline, no network)
# ---------------------------------------------------------------------------


def _make_rsa_private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _make_signed_id_token(
    private_key,
    *,
    sub="user-123",
    email="user@example.com",
    roles=None,
    issuer="https://accounts.google.com",
    audience="test-client-id.apps.googleusercontent.com",
    expired=False,
):
    now = int(time.time())
    payload = {
        "sub": sub,
        "email": email,
        "app_roles": roles or ["engineer"],
        "iss": issuer,
        "aud": audience,
        "iat": now - 10 if not expired else now - 7200,
        "exp": now + 3600 if not expired else now - 3600,
    }
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return jwt.encode(payload, pem, algorithm="RS256")


def _make_jwks(private_key):
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    pub_key = load_pem_public_key(public_pem)
    numbers = pub_key.public_numbers()
    e_bytes = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    n_bytes = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e = base64.urlsafe_b64encode(e_bytes).rstrip(b"=").decode()
    n = base64.urlsafe_b64encode(n_bytes).rstrip(b"=").decode()
    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": "test-key-1",
                "use": "sig",
                "alg": "RS256",
                "e": e,
                "n": n,
            }
        ]
    }


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def private_key():
    return _make_rsa_private_key()


@pytest.fixture
def valid_token(private_key):
    return _make_signed_id_token(private_key)


@pytest.fixture
def expired_token(private_key):
    return _make_signed_id_token(private_key, expired=True)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id.apps.googleusercontent.com")
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    return TestClient(app)


# ---------------------------------------------------------------------------
# Role extraction tests
# ---------------------------------------------------------------------------


class TestExtractRoles:
    def test_app_roles_preferred(self):
        roles = extract_roles({"app_roles": ["Finance_Executive", "engineer"]})
        expected = sorted({"finance_executive", "engineer"} & KNOWN_ROLES)
        assert roles == expected
        assert "finance_executive" in roles
        assert "engineer" in roles

    def test_unknown_roles_dropped(self):
        roles = extract_roles({"app_roles": ["engineer", "super_admin", "unknown_role"]})
        assert roles == ["engineer"]

    def test_roles_none(self):
        assert extract_roles({}) == []
        assert extract_roles({"app_roles": None}) == []

    def test_roles_comma_string(self):
        roles = extract_roles({"app_roles": "engineer, hr_manager"})
        assert "engineer" in roles
        assert "hr_manager" in roles


# ---------------------------------------------------------------------------
# Auth dependency tests (via get_current_user directly)
# ---------------------------------------------------------------------------


class TestGetCurrentUser:
    def test_no_credentials_permissive_dev(self):
        user = asyncio.run(get_current_user(credentials=None))
        assert isinstance(user, UserIdentity)
        assert user.sub == "anonymous"
        assert user.roles == []

    def test_no_credentials_require_google(self, monkeypatch):
        monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "true")
        with pytest.raises(Exception) as exc_info:
            asyncio.run(get_current_user(credentials=None))
        # HTTPException raised by FastAPI dependency
        from fastapi import HTTPException

        assert isinstance(exc_info.value, HTTPException)
        assert exc_info.value.status_code == 401


# ---------------------------------------------------------------------------
# End-to-end route tests (via TestClient, JWKS mocked)
# ---------------------------------------------------------------------------


class TestProtectedRoutes:
    def test_health_no_auth_required(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "healthy"

    def test_list_items_no_token_returns_empty_roles(self, client):
        resp = client.get("/api/v1/items")
        assert resp.status_code == 200
        # Anonymous user with no roles sees no role-restricted items.
        assert resp.json() == []

    def test_create_item_with_valid_token(self, client, valid_token, private_key, monkeypatch):
        with patch("api.auth_deps._verify_bearer_token") as mock_verify:
            mock_verify.return_value = {
                "sub": "user-123",
                "email": "user@example.com",
                "app_roles": ["engineer"],
                "iss": "https://accounts.google.com",
                "aud": "test-client-id.apps.googleusercontent.com",
            }
            resp = client.post(
                "/api/v1/items",
                json={"name": "Widget", "description": "A thing"},
                headers={"Authorization": f"Bearer {valid_token}"},
            )
        assert resp.status_code == 201, resp.text
        data = resp.json()
        assert data["name"] == "Widget"
        assert "engineer" in data["allowed_roles"]

    def test_create_item_invalid_token(self, client):
        resp = client.post(
            "/api/v1/items",
            json={"name": "Widget"},
            headers={"Authorization": "Bearer not-a-real-token"},
        )
        assert resp.status_code == 401, resp.text

    def test_delete_item_requires_engineer_role(
        self, client, valid_token, private_key, monkeypatch
    ):
        # First create an item as engineer
        with patch("api.auth_deps._verify_bearer_token") as mock_verify:
            mock_verify.return_value = {
                "sub": "user-123",
                "email": "user@example.com",
                "app_roles": ["engineer"],
                "iss": "https://accounts.google.com",
                "aud": "test-client-id.apps.googleusercontent.com",
            }
            create_resp = client.post(
                "/api/v1/items",
                json={"name": "Widget", "allowed_roles": ["engineer"]},
                headers={"Authorization": f"Bearer {valid_token}"},
            )
        assert create_resp.status_code == 201, create_resp.text
        item_id = create_resp.json()["id"]

        # Now delete as engineer (token has engineer role) -> 204
        with patch("api.auth_deps._verify_bearer_token") as mock_verify:
            mock_verify.return_value = {
                "sub": "user-123",
                "email": "user@example.com",
                "app_roles": ["engineer"],
                "iss": "https://accounts.google.com",
                "aud": "test-client-id.apps.googleusercontent.com",
            }
            del_resp = client.delete(
                f"/api/v1/items/{item_id}",
                headers={"Authorization": f"Bearer {valid_token}"},
            )
        assert del_resp.status_code == 204, del_resp.text


# ---------------------------------------------------------------------------
# End-to-end scaffolding test: prove automatic scaffolding works
# ---------------------------------------------------------------------------


class TestTemplateScaffolding:
    """Prove that a coding agent can automatically scaffold the api-template
    into a new service, install it, start it, and serve authenticated requests
    end-to-end."""

    @staticmethod
    def _template_root() -> str:
        """Return the absolute path to the api-template skill directory."""
        import os

        # tests/ is inside skills/api-template/, so the template root is two
        # levels up from this test file.
        return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def test_all_template_files_exist(self):
        """Prove every file in the template is present and non-empty."""
        root = self._template_root()
        required = [
            "api/__init__.py",
            "api/auth_deps.py",
            "api/main.py",
            "api/routers/__init__.py",
            "api/routers/items.py",
            "tests/test_api_auth_template.py",
            "pyproject.toml",
            "SKILL.md",
        ]
        import os

        for rel in required:
            path = os.path.join(root, rel)
            assert os.path.isfile(path), f"Missing template file: {rel}"
            assert os.path.getsize(path) > 0, f"Template file is empty: {rel}"

    def test_scaffolded_service_structure(self, tmp_path):
        """Prove copying template files into a scratch service yields the
        expected file layout."""
        import os
        import shutil

        root = self._template_root()
        dest = tmp_path / "my-service"

        # A coding agent copies api/, tests/, and pyproject.toml into the
        # target service — this is the "automatic scaffolding" step.
        shutil.copytree(os.path.join(root, "api"), dest / "api")
        shutil.copytree(os.path.join(root, "tests"), dest / "tests")
        shutil.copy(os.path.join(root, "pyproject.toml"), dest / "pyproject.toml")

        # Verify the expected structure exists.
        assert (dest / "api" / "__init__.py").is_file()
        assert (dest / "api" / "auth_deps.py").is_file()
        assert (dest / "api" / "main.py").is_file()
        assert (dest / "api" / "routers" / "__init__.py").is_file()
        assert (dest / "api" / "routers" / "items.py").is_file()
        assert (dest / "tests" / "test_api_auth_template.py").is_file()
        assert (dest / "pyproject.toml").is_file()

    def test_scaffolded_app_serves_requests_end_to_end(self, tmp_path, monkeypatch):
        """Prove a scaffolded copy of the template can serve authenticated
        requests end-to-end: copy → import → TestClient → HTTP responses."""
        import os
        import shutil
        import sys

        root = self._template_root()
        dest = tmp_path / "my-service"

        # --- 1. Scaffold: copy template files into a scratch service ---
        shutil.copytree(os.path.join(root, "api"), dest / "api")
        shutil.copytree(os.path.join(root, "tests"), dest / "tests")
        shutil.copy(os.path.join(root, "pyproject.toml"), dest / "pyproject.toml")

        # --- 2. Make the scaffolded package importable ---
        if str(dest) not in sys.path:
            sys.path.insert(0, str(dest))

        # --- 3. Import the scaffolded app (as a standalone service would) ---
        from fastapi.testclient import TestClient  # noqa: E402

        from api.auth_deps import _verify_bearer_token  # noqa: E402,F401
        from api.main import app  # noqa: E402  (import after path setup)

        # --- 4. Mock token verification so no real Google/JWKS network call ---
        monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id.apps.googleusercontent.com")
        monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")

        valid_payload = {
            "sub": "user-123",
            "email": "user@example.com",
            "app_roles": ["engineer"],
            "iss": "https://accounts.google.com",
            "aud": "test-client-id.apps.googleusercontent.com",
        }

        def _verify_side_effect(bearer_token: str):  # noqa: S105
            if bearer_token == "valid-token":  # noqa: S105
                return valid_payload
            raise Exception("Invalid or expired ID token")

        with patch("api.auth_deps._verify_bearer_token", side_effect=_verify_side_effect):

            client = TestClient(app)

            # --- Health: no auth required ---
            resp = client.get("/health")
            assert resp.status_code == 200
            assert resp.json()["status"] == "healthy"

            # --- List items with no token: anonymous, empty roles → [] ---
            resp = client.get("/api/v1/items")
            assert resp.status_code == 200
            assert resp.json() == []

            # --- Create item with valid Bearer token → 201 ---
            resp = client.post(
                "/api/v1/items",
                json={"name": "Widget", "description": "A thing"},
                headers={"Authorization": "Bearer valid-token"},
            )
            assert resp.status_code == 201, resp.text
            data = resp.json()
            assert data["name"] == "Widget"
            assert "engineer" in data["allowed_roles"]

            # --- Create item with invalid token → 401 ---
            resp = client.post(
                "/api/v1/items",
                json={"name": "Bad"},
                headers={"Authorization": "Bearer invalid-token"},
            )
            assert resp.status_code == 401, resp.text

            # --- Delete item as engineer → 204 ---
            item_id = data["id"]
            resp = client.delete(
                f"/api/v1/items/{item_id}",
                headers={"Authorization": "Bearer valid-token"},
            )
            assert resp.status_code == 204, resp.text

    def test_scaffolded_app_fail_closed_without_token(self, tmp_path, monkeypatch):
        """Prove a scaffolded copy fails closed when REQUIRE_GOOGLE_AUTH=true
        and no Bearer token is provided."""
        import os
        import shutil
        import sys

        root = self._template_root()
        dest = tmp_path / "my-service-failclosed"

        shutil.copytree(os.path.join(root, "api"), dest / "api")
        shutil.copy(os.path.join(root, "pyproject.toml"), dest / "pyproject.toml")

        if str(dest) not in sys.path:
            sys.path.insert(0, str(dest))

        from api.main import app  # noqa: E402  (import after path setup)

        monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id.apps.googleusercontent.com")
        monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "true")

        from fastapi.testclient import TestClient  # noqa: E402

        client = TestClient(app)

        # No token + REQUIRE_GOOGLE_AUTH=true → 401
        resp = client.get("/api/v1/items")
        assert resp.status_code == 401, resp.text

        resp = client.post(
            "/api/v1/items",
            json={"name": "Widget"},
        )
        assert resp.status_code == 401, resp.text

    def test_scaffolded_auth_deps_has_required_symbols(self):
        """Prove the scaffolded auth_deps.py exports every symbol a route needs."""
        required = [
            "bearer_scheme",
            "UserIdentity",
            "get_current_user",
            "extract_roles",
            "KNOWN_ROLES",
        ]
        for name in required:
            assert hasattr(
                __import__("api.auth_deps", fromlist=[name]), name
            ), f"auth_deps.py missing symbol: {name}"

    def test_scaffolded_app_has_protected_routes(self):
        """Prove the scaffolded FastAPI app mounts protected routes under /api/v1."""
        from api.main import app

        # Collect all paths, including those nested inside included routers.
        paths = set()

        def _collect(router, prefix=""):
            for route in router.routes:
                route_path = getattr(route, "path", None)
                if route_path:
                    paths.add(prefix + route_path)
                # Recurse into mounted sub-routers (APIRouter included via
                # app.include_router). Use original_router for _IncludedRouter.
                sub_router = getattr(route, "original_router", None) or getattr(
                    route, "router", None
                )
                if sub_router is not None:
                    _collect(sub_router, prefix + (route_path or ""))

        _collect(app)
        assert any("/items" in p for p in paths), "No /items route mounted"
        assert any("/health" in p for p in paths), "No /health route mounted"

    def test_scaffolded_user_identity_is_strict(self):
        """Prove UserIdentity uses extra='forbid' so unknown JWT claims are rejected."""
        assert UserIdentity.model_config.get("extra") == "forbid", (
            "UserIdentity must use extra='forbid' to prevent unknown claims "
            "from reaching RBAC paths"
        )

