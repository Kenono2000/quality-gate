"""Unit tests for governance controls extracted into quality-gate."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from quality_gate import (
    AgentLoopGuard,
    GroundingGuardrail,
    RAGTriadEvaluator,
    RAGTriadScore,
    UserClaims,
    claims_from_payload,
    reorder_chunks_extremities,
    sanitize_roles_for_query,
    truncate_tool_output,
)


def test_grounding_guardrail_validate_response_citations_and_refusal() -> None:
    chunks = [{"title": "Security Policy", "chunk_index": 2, "content": "MFA is required."}]

    ok = GroundingGuardrail.validate_response(
        "MFA is required for all accounts [Doc: Security Policy, Chunk 2].",
        chunks,
    )
    assert ok["grounded"] is True
    assert ok["citations_found"] == [("Security Policy", "2")]

    refusal = GroundingGuardrail.validate_response(
        "I do not have sufficient information in the authorized documents.",
        chunks,
    )
    assert refusal["grounded"] is True
    assert refusal["admitted_unknown"] is True

    missing = GroundingGuardrail.validate_response("MFA is required.", chunks)
    assert missing["grounded"] is False
    assert missing["violations"]

    hallucinated_doc = GroundingGuardrail.validate_response(
        "See [Doc: Secret Memo, Chunk 0].",
        chunks,
    )
    assert hallucinated_doc["grounded"] is False
    assert "Secret Memo" in hallucinated_doc["violations"][0]


def test_grounding_guardrail_prefix_cached_prompt_is_deterministic() -> None:
    res1 = GroundingGuardrail.assemble_prefix_cached_prompt(
        "[Doc: Policy, Chunk 0]: MFA required.",
        "Is MFA required?",
    )
    res2 = GroundingGuardrail.assemble_prefix_cached_prompt(
        "[Doc: Policy, Chunk 0]: MFA required.",
        "Is MFA required?",
    )
    assert res1["prefix_hash"] == res2["prefix_hash"]
    assert res1["static_prefix_tokens"] > 0
    assert "USER QUESTION: Is MFA required?" in res1["prompt"]


def test_rag_triad_evaluator_pass_and_strict_gate_block() -> None:
    chunks = [
        {
            "title": "Zero Trust Policy",
            "chunk_index": 0,
            "content": "Zero trust authentication enforces least-privilege RBAC and token validation.",
            "similarity": 0.92,
        }
    ]
    good_answer = (
        "Zero trust authentication enforces least-privilege RBAC and token validation "
        "[Doc: Zero Trust Policy, Chunk 0]."
    )
    triad = RAGTriadEvaluator.evaluate_triad(
        "How does zero trust authentication work?",
        good_answer,
        chunks,
    )
    assert isinstance(triad, RAGTriadScore)
    assert triad.status == "PASS"
    assert triad.faithfulness >= 0.70

    final_ok, _, blocked_ok = RAGTriadEvaluator.enforce_grounding_gate(
        "How does zero trust authentication work?",
        good_answer,
        chunks,
        strict=True,
    )
    assert blocked_ok is False
    assert final_ok == good_answer

    final_bad, triad_bad, blocked_bad = RAGTriadEvaluator.enforce_grounding_gate(
        "How does zero trust authentication work?",
        "Bananas grow on tropical trees in summer.",
        chunks,
        strict=True,
    )
    assert blocked_bad is True
    assert triad_bad.status == "FAIL"
    assert final_bad == RAGTriadEvaluator.SAFE_REFUSAL_TEXT

    _, _, blocked_sim = RAGTriadEvaluator.enforce_grounding_gate(
        "How does zero trust authentication work?",
        good_answer,
        chunks,
        strict=True,
        min_context_similarity=0.95,
    )
    assert blocked_sim is True


def test_reorder_chunks_extremities() -> None:
    chunks = [{"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}, {"id": 5}]
    reordered = reorder_chunks_extremities(chunks)
    assert [c["id"] for c in reordered] == [1, 3, 5, 4, 2]
    assert reorder_chunks_extremities([{"id": 1}]) == [{"id": 1}]


def test_agent_loop_guard_and_truncate_tool_output() -> None:
    guard = AgentLoopGuard(max_steps=3, max_tool_repeats=2)
    assert guard.record_step("logs.query").passed is True
    assert guard.record_step("logs.query").passed is True
    repeat_res = guard.record_step("logs.query")
    assert repeat_res.passed is False
    assert "max_tool_repeats" in repeat_res.violations[0]

    step_res = guard.record_step("metrics.query")
    assert step_res.passed is False
    assert "max_steps" in step_res.violations[0]

    guard.reset()
    assert guard.steps == 0
    assert guard.record_step("logs.query").passed is True

    assert truncate_tool_output("short", max_chars=20) == "short"
    truncated = truncate_tool_output("x" * 100, max_chars=30)
    assert len(truncated) == 30
    assert truncated.endswith("...[truncated]")


def test_sanitize_roles_for_query_fail_closed() -> None:
    known = {"engineer", "finance_executive"}
    assert sanitize_roles_for_query(None, known_roles=known) == []
    assert sanitize_roles_for_query("engineer", known_roles=known) == []
    roles = sanitize_roles_for_query(
        ["engineer", "'; DROP TABLE users;--", 123, "custom_role", "  "],
        known_roles=known,
    )
    assert roles == ["engineer", "custom_role"]


def test_user_claims_strict_validation() -> None:
    claims = claims_from_payload(
        {
            "sub": " user-123 ",
            "email": " Alice@Example.COM ",
            "app_roles": [" Engineer ", "ADMIN"],
            "tid": " Org-42 ",
            "aud": "api",
        }
    )
    assert claims.sub == "user-123"
    assert claims.email == "alice@example.com"
    assert claims.roles == ["engineer", "admin"]
    assert claims.tenant_id == "org-42"

    with pytest.raises(ValidationError):
        UserClaims(sub="u1", unknown_field="nope")  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        claims_from_payload({"sub": ""})
