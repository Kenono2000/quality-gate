"""Tests for model fallback transparency contract and PolicyBundle model pinning."""

from __future__ import annotations

import pytest

from quality_gate import AuditLogger, FallbackDecision, PolicyBundle, RuntimeToolPEP


def test_fallback_decision_flags() -> None:
    visible = FallbackDecision(
        original_model="claude-opus-next",
        effective_model="claude-opus-5.5",
        reason_code="policy_block_pretraining",
        user_visible=True,
        opt_in_approved=True,
    )
    assert visible.is_downgrade is True
    assert visible.is_silent is False

    silent = FallbackDecision(
        original_model="claude-opus-next",
        effective_model="claude-opus-5.5",
        reason_code="policy_block_pretraining",
        user_visible=False,
    )
    assert silent.is_downgrade is True
    assert silent.is_silent is True

    same = FallbackDecision(
        original_model="claude-opus-5.5",
        effective_model="claude-opus-5.5",
        reason_code="none",
        user_visible=False,
    )
    assert same.is_downgrade is False
    assert same.is_silent is False


def test_audit_logger_blocks_silent_fallback_and_persists_counts(tmp_path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=log_path)

    with pytest.raises(ValueError, match="Silent model fallback"):
        logger.record_model_fallback(
            actor="agent-1",
            resource="llm-router",
            original_model="claude-opus-next",
            effective_model="claude-opus-5.5",
            reason_code="pretraining_block",
            user_visible=False,
        )

    ev = logger.record_model_fallback(
        actor="agent-1",
        resource="llm-router",
        original_model="claude-opus-next",
        effective_model="claude-opus-5.5",
        reason_code="pretraining_block",
        user_visible=True,
        opt_in_approved=True,
    )
    assert ev.outcome == "fallback_applied"
    assert logger.fallback_stats() == {"total_fallbacks": 2, "silent_fallbacks": 1}

    evidence = logger.export_compliance_evidence()
    assert evidence["model_fallbacks"] == 2
    assert evidence["silent_fallbacks"] == 1
    assert evidence["chain_valid"] is True

    # Reload from JSONL and verify counters survive restart.
    reloaded = AuditLogger(log_path=log_path)
    assert reloaded.fallback_stats() == {"total_fallbacks": 2, "silent_fallbacks": 1}


def test_audit_logger_enforces_require_opt_in() -> None:
    logger = AuditLogger()
    with pytest.raises(ValueError, match="opt_in_approved=True"):
        logger.record_model_fallback(
            actor="agent-1",
            resource="api-router",
            original_model="claude-opus-next",
            effective_model="claude-opus-5.5",
            reason_code="pretraining_block",
            user_visible=True,
            opt_in_approved=False,
            require_opt_in=True,
        )
    assert logger.fallback_stats() == {"total_fallbacks": 1, "silent_fallbacks": 0}
    assert logger.events()[-1].outcome == "denied"


def test_audit_logger_rejects_empty_fallback_fields() -> None:
    logger = AuditLogger()
    with pytest.raises(ValueError, match="non-empty"):
        logger.record_model_fallback(
            actor="agent-1",
            resource="api-router",
            original_model="",
            effective_model="claude-opus-5.5",
            reason_code="pretraining_block",
        )


def test_policy_bundle_model_pinning_and_cooling_off() -> None:
    base = PolicyBundle.from_dict({"version": "1.0"})
    pinned = PolicyBundle.from_dict(
        {
            "version": "1.0",
            "allowed_models": ["claude-opus-next", "claude-opus-5.5"],
            "blocked_models": ["unvetted-preview"],
            "allow_fallback_models": ["claude-opus-5.5"],
            "min_model_release_age_days": 14,
            "deny_by_default": True,
        }
    )
    assert pinned.policy_hash != base.policy_hash

    assert RuntimeToolPEP.validate_model_selection(
        "claude-opus-next", policy=pinned, release_age_days=21
    ).passed
    assert not RuntimeToolPEP.validate_model_selection(
        "unvetted-preview", policy=pinned, release_age_days=30
    ).passed
    assert not RuntimeToolPEP.validate_model_selection(
        "other-model", policy=pinned, release_age_days=30
    ).passed
    assert not RuntimeToolPEP.validate_model_selection(
        "claude-opus-next", policy=pinned, release_age_days=7
    ).passed
    assert not RuntimeToolPEP.validate_model_selection(
        "claude-opus-next", policy=pinned, release_age_days=None
    ).passed

    # Fallback checks
    assert RuntimeToolPEP.validate_model_selection(
        "claude-opus-5.5",
        policy=pinned,
        is_fallback=True,
        user_visible=True,
        release_age_days=30,
    ).passed
    assert not RuntimeToolPEP.validate_model_selection(
        "claude-opus-5.5",
        policy=pinned,
        is_fallback=True,
        user_visible=False,
        release_age_days=30,
    ).passed
    assert not RuntimeToolPEP.validate_model_selection(
        "claude-opus-next",
        policy=pinned,
        is_fallback=True,
        user_visible=True,
        release_age_days=30,
    ).passed


def test_policy_bundle_rejects_invalid_cooling_off_and_unallowlisted_fallback() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        PolicyBundle.from_dict({"min_model_release_age_days": -1})
    with pytest.raises(ValueError, match="integer"):
        PolicyBundle.from_dict({"min_model_release_age_days": True})

    strict_default = PolicyBundle.from_dict({"deny_by_default": True})
    assert not RuntimeToolPEP.validate_model_selection(
        "claude-opus-5.5",
        policy=strict_default,
        is_fallback=True,
        user_visible=True,
        opt_in_approved=False,
    ).passed
    assert RuntimeToolPEP.validate_model_selection(
        "claude-opus-5.5",
        policy=strict_default,
        is_fallback=True,
        user_visible=True,
        opt_in_approved=True,
    ).passed
