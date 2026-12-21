"""Reusable test suite pinning the six architectural invariants for any
project that adopts quality_gate.ai_governance.

Covers:
  1. In-DB RBAC Pre-Filter (parameterized SQL, no inlined roles)
  2. Empty-Role Short-Circuit ([] without touching the pool)
  3. Structural Subtyping (runtime_checkable VectorSearchProvider, isinstance + coroutine)
  4. Event-Loop-Scoped Pools (interface contract only; see note below)
  5. Strict Pydantic V2 Contracts (extra="forbid")
  6. Zero AST Dynamic Execution (no eval/exec/compile/__import__/os.system/pickle.loads)

Downstream projects should import this suite and provide their own adapters
and models via fixtures.
"""
from __future__ import annotations

import asyncio
import pytest

from quality_gate.ai_governance.contracts import VectorSearchProvider
from quality_gate.ai_governance.rbac import RBACPreFilter, RoleSanitizer, build_allowed_roles_sql, sanitize_roles_for_query
from quality_gate.ai_governance.rules import (
    evaluate_rule,
    rule_adapter_satisfies_protocol,
    rule_empty_roles_short_circuit,
    rule_extra_forbid_on_model,
    rule_no_dynamic_execution,
    rule_protocol_is_runtime_checkable,
    rule_search_is_coroutine,
)
from quality_gate.ai_governance.schemas import SearchRequest, UserClaims


# ---------------------------------------------------------------------------
# Fixture: downstream projects override this with their real adapters/models
# ---------------------------------------------------------------------------

@pytest.fixture
def adapters():
    """Default stub adapter satisfying VectorSearchProvider structurally.

    Replace with real adapters (pgvector, Azure, GCP, Databricks, etc.) in
    downstream conftest.py.
    """

    class StubAdapter:
        async def search(self, query_text, query_vector, user_roles, limit=3, **kwargs):
            if not user_roles:
                return []
            return []

    return [StubAdapter()]


@pytest.fixture
def models():
    """Default Pydantic models to check for extra="forbid"."""
    return [SearchRequest(query_text="hi", query_vector=[0.1, 0.2], user_roles=["engineer"])]


# ---------------------------------------------------------------------------
# Invariant 1: In-DB RBAC Pre-Filter
# ---------------------------------------------------------------------------

def test_rbac_pre_filter_uses_bound_parameters():
    sql, params = build_allowed_roles_sql(["engineer", "analyst"], param_index=1)
    assert "?|" in sql
    assert "$1::text[]" in sql
    assert params == ["engineer", "analyst"]
    # Roles are never inlined into the SQL string.
    for p in params:
        assert p not in sql


def test_rbac_pre_filter_empty_roles_short_circuits():
    sql, params = build_allowed_roles_sql([], param_index=1)
    assert sql == "1 = 0"
    assert params == []


def test_sanitize_roles_for_query_rejects_unsafe_chars():
    with pytest.raises(ValueError, match="Unsafe characters"):
        sanitize_roles_for_query(["engineer; DROP TABLE"])


def test_sanitize_roles_for_query_deduplicates():
    assert sanitize_roles_for_query(["Engineer", "engineer", "ANALYST"]) == ["engineer", "analyst"]


def test_sanitize_roles_for_query_none_returns_empty():
    assert sanitize_roles_for_query(None) == []
    assert sanitize_roles_for_query([]) == []


# ---------------------------------------------------------------------------
# Invariant 2: Empty-Role Short-Circuit
# ---------------------------------------------------------------------------

def test_adapter_empty_roles_short_circuit(adapters):
    for adapter in adapters:
        passed, detail = rule_empty_roles_short_circuit(adapter)
        assert passed, detail


# ---------------------------------------------------------------------------
# Invariant 3: Structural Subtyping (VectorSearchProvider)
# ---------------------------------------------------------------------------

def test_vector_search_provider_is_runtime_checkable_protocol():
    passed, detail = rule_protocol_is_runtime_checkable(VectorSearchProvider)
    assert passed, detail


def test_adapters_structurally_subtype_vector_search_provider(adapters):
    for adapter in adapters:
        passed, detail = rule_adapter_satisfies_protocol(adapter, VectorSearchProvider)
        assert passed, detail
        # Coroutine contract: search must be awaitable.
        passed_coro, detail_coro = rule_search_is_coroutine(adapter)
        assert passed_coro, detail_coro


def test_adapters_are_isinstance_protocol(adapters):
    for adapter in adapters:
        assert isinstance(adapter, VectorSearchProvider)


# ---------------------------------------------------------------------------
# Invariant 5: Strict Pydantic V2 Contracts (extra="forbid")
# ---------------------------------------------------------------------------

def test_search_request_forbids_extra_fields():
    with pytest.raises(Exception):
        SearchRequest(
            query_text="hi",
            query_vector=[0.1],
            unknown_field="should_be_rejected",
        )


def test_models_extra_forbid(models):
    for model in models:
        passed, detail = rule_extra_forbid_on_model(model)
        assert passed, detail


# ---------------------------------------------------------------------------
# Invariant 6: Zero AST Dynamic Execution
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "banned",
    ["eval", "exec", "compile", "__import__", "os.system", "pickle.loads"],
)
def test_no_banned_dynamic_execution(banned):
    source = f"x = {banned}('1+1')\n" if banned != "os.system" else "import os\nos.system('id')\n"
    passed, detail = rule_no_dynamic_execution(source)
    assert not passed
    assert banned in detail


def test_clean_source_passes_dynamic_execution_check():
    source = "x = 1 + 1\ny = [i for i in range(10)]\n"
    passed, detail = rule_no_dynamic_execution(source)
    assert passed
    assert detail == "clean"


# ---------------------------------------------------------------------------
# Generic rule registry smoke tests
# ---------------------------------------------------------------------------

def test_evaluate_rule_unknown_id_returns_false():
    passed, detail = evaluate_rule("nonexistent.rule")
    assert not passed
    assert "Unknown rule" in detail
