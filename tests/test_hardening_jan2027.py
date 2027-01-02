"""Unit tests for Jan 2027 hardening: CVE parity, CVE-2026-51994 SSRF, rag_policy hash pin."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gate.guardrails import DependencySupplyChainScanner, RuntimeToolPEP
from gate.rag_pipeline_integration import compute_policy_hash, load_policy

POLICY_PATH = Path(__file__).resolve().parents[1] / "gate" / "rag_policy.json"


def test_new_cve_ranges_registered() -> None:
    ranges = DependencySupplyChainScanner._VULNERABLE_RANGES
    assert "mcp-shell" in ranges and "CVE-2026-55581" in ranges["mcp-shell"][2]
    assert "lm-studio" in ranges and "CVE-2026-133995" in ranges["lm-studio"][2]
    assert "f5-ai-guardrails" in ranges and "CVE-2026-144435" in ranges["f5-ai-guardrails"][2]
    assert "litellm" in ranges and "CVE-2026-145672" in ranges["litellm"][2]
    assert "mcp-atlassian" in ranges and "CVE-2026-152979" in ranges["mcp-atlassian"][2]


def test_validate_resource_metadata_header_blocks_ssrf() -> None:
    bad = 'Bearer realm="mcp", resource_metadata="http://169.254.169.254/latest/meta-data/"'
    res = RuntimeToolPEP.validate_resource_metadata_header(bad)
    assert not res.passed
    assert any("CVE-2026-51994" in v for v in res.violations)


def test_validate_resource_metadata_header_allows_allowlisted_host() -> None:
    ok = 'Bearer resource_metadata="https://auth.example.com/.well-known/oauth-protected-resource"'
    res = RuntimeToolPEP.validate_resource_metadata_header(ok, allowed_hosts=["auth.example.com"])
    assert res.passed


def test_validate_resource_metadata_header_no_param_passes() -> None:
    res = RuntimeToolPEP.validate_resource_metadata_header('Bearer realm="mcp"')
    assert res.passed


def test_rag_policy_hash_verified() -> None:
    policy = load_policy(POLICY_PATH, verify_hash=True)
    assert "policy_hash" in policy
    assert policy["policy_hash"] == compute_policy_hash(policy)


def test_rag_policy_tamper_fails_closed(tmp_path: Path) -> None:
    tampered = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    tampered["out_of_scope_patterns"].append("(a+)+$")
    out = tmp_path / "rag_policy.json"
    out.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="integrity check failed"):
        load_policy(out, verify_hash=True)
