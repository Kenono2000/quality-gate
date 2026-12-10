"""Tests for extracted access-control, auditability, and agentic guardrails."""

from __future__ import annotations

from pathlib import Path

from quality_gate import (
    AuditLogger,
    RolePolicy,
    SlidingWindowRateLimiter,
    StaticPolicyScanner,
    TokenCircuitBreaker,
)


def test_role_policy_deny_by_default_and_allow() -> None:
    policy = RolePolicy(known_roles=["engineer", "auditor"], deny_by_default=True)
    denied = policy.evaluate(user_roles=["unknown_role"], required_roles=["engineer"])
    assert not denied.allowed
    assert denied.granted_roles == ()
    assert denied.missing_roles == ("engineer",)

    allowed = policy.evaluate(user_roles=["Engineer", "unknown"], required_roles=["engineer"])
    assert allowed.allowed
    assert allowed.granted_roles == ("engineer",)


def test_audit_logger_hash_chain_and_jsonl(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path=log_file)
    ev1 = audit.record("rbac.check", "alice", "doc:1", "read", "allow", {"role": "engineer"})
    ev2 = audit.record("guardrail.scan", "bob", "app.py", "scan", "pass")

    assert ev2.prev_hash == ev1.event_hash
    assert audit.verify_chain() is True
    assert len(log_file.read_text(encoding="utf-8").splitlines()) == 2


def test_rate_limiter_and_token_circuit_breaker() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10.0)
    assert limiter.allow_request("agent-1", now=1.0)[0] is True
    assert limiter.allow_request("agent-1", now=2.0)[0] is True
    allowed, remaining, retry_after = limiter.allow_request("agent-1", now=3.0)
    assert allowed is False
    assert remaining == 0
    assert retry_after > 0.0

    breaker = TokenCircuitBreaker(max_tokens_per_request=100, max_tokens_per_caller=150)
    assert breaker.consume("agent-1", 80).passed is True
    assert breaker.consume("agent-1", 80).passed is False  # exceeds cumulative 150
    breaker.set_blocked("agent-1", True)
    assert breaker.consume("agent-1", 10).passed is False


def test_static_policy_scanner_catches_dangerous_ast_and_secrets() -> None:
    scanner = StaticPolicyScanner()
    bad_code = 'import subprocess\nsubprocess.run("ls", shell=True)\neval("1+1")\n'
    res = scanner.scan_python(bad_code, "bad.py")
    assert res.passed is False
    assert len(res.violations) == 2

    clean_code = "def add(a: int, b: int) -> int:\n    return a + b\n"
    assert scanner.scan_python(clean_code, "clean.py").passed is True

    unsafe_deser = "import pickle\npickle.loads(b'data')\n"
    assert scanner.scan_python(unsafe_deser, "deser.py").passed is False


def test_audit_logger_resumes_hash_chain_across_restarts(tmp_path: Path) -> None:
    log_file = tmp_path / "audit_resume.jsonl"
    first = AuditLogger(log_path=log_file)
    ev1 = first.record("rbac.check", "alice", "doc:1", "read", "allow")
    second = AuditLogger(log_path=log_file)
    ev2 = second.record("rbac.check", "bob", "doc:2", "read", "allow")
    assert ev2.prev_hash == ev1.event_hash
    assert second.verify_file() is True

    # Tampering with disk JSONL must fail verify_file()
    tampered = log_file.read_text(encoding="utf-8").replace('"allow"', '"deny"', 1)
    log_file.write_text(tampered, encoding="utf-8")
    assert second.verify_file() is False


def test_role_policy_require_approval_and_args_pinning() -> None:
    policy = RolePolicy(known_roles=["engineer"], deny_by_default=True)
    decision = policy.evaluate(
        user_roles=["engineer"],
        required_roles=["engineer"],
        require_approval=True,
        args_payload='{"action":"drop_table"}',
        required_approvers=2,
    )
    assert decision.allowed is False
    assert decision.require_approval is True
    assert decision.required_approvers == 2
    assert len(decision.args_sha256) == 64
