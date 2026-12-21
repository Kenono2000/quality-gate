"""AI governance and architectural invariant operationalization.

Reusable implementation of NIST AI RMF (Govern, Map, Measure, Manage),
ISO/IEC 42001 AIMS, and EU CRA secure-by-default controls.

Submodules:
    contracts    - @runtime_checkable structural subtyping protocols (PEP 544).
    schemas      - Pydantic V2 models with extra="forbid".
    rules        - Composable invariant rules ((passed, detail) functions).
    validators   - Global AST/static scanners (zero dynamic execution).
    rbac         - Reusable role sanitization and RBAC pre-filtering.
    pipeline     - Integration hooks into the quality-gate pipeline/CLI.
"""

from __future__ import annotations

from quality_gate.ai_governance.contracts import VectorSearchProvider
from quality_gate.ai_governance.pipeline import run_governance_gate
from quality_gate.ai_governance.rbac import (
    RBACPreFilter,
    RoleSanitizer,
    build_allowed_roles_sql,
    sanitize_roles_for_query,
)
from quality_gate.ai_governance.rules import (
    RULE_REGISTRY,
    evaluate_all,
    evaluate_rule,
    rule_adapter_satisfies_protocol,
    rule_empty_roles_short_circuit,
    rule_extra_forbid_on_model,
    rule_no_dynamic_execution,
    rule_protocol_is_runtime_checkable,
    rule_search_is_coroutine,
)
from quality_gate.ai_governance.schemas import (
    SearchRequest,
    SearchResponse,
    SecureBaseModel,
    UserClaims,
)
from quality_gate.ai_governance.validators import BANNED_CALLS, scan_directory, scan_file

__all__ = [
    "BANNED_CALLS",
    "RBACPreFilter",
    "RoleSanitizer",
    "RULE_REGISTRY",
    "SearchRequest",
    "SearchResponse",
    "SecureBaseModel",
    "UserClaims",
    "VectorSearchProvider",
    "build_allowed_roles_sql",
    "evaluate_all",
    "evaluate_rule",
    "rule_adapter_satisfies_protocol",
    "rule_empty_roles_short_circuit",
    "rule_extra_forbid_on_model",
    "rule_no_dynamic_execution",
    "rule_protocol_is_runtime_checkable",
    "rule_search_is_coroutine",
    "run_governance_gate",
    "sanitize_roles_for_query",
    "scan_directory",
    "scan_file",
]
