# Changelog

All notable changes to this project are documented in this file.
Versions follow git tags (semantic-ish: major.minor.patch).

## [0.2.1] - 2026-12-25

### Added

- `DependencySupplyChainScanner.scan_manifest()` now enforces the immutable-ref
  doctrine: moving branch refs (`git+…@main|master|HEAD|develop|dev|stable|…`),
  VCS URLs with no explicit ref (default-branch tracking), and uv-lock git
  stanzas with `branch = "<moving>"` are reported as violations. Findings
  surface as blocking `DEP-SEC-001` entries through the existing
  pipeline/CLI/SARIF wiring with zero consumer-side changes. Commit SHAs,
  version tags, and any other pinned value pass by design. Detection is
  deliberately conservative: only `git+`-prefixed or `.git`-marked URLs count
  as dependencies, so homepage/PyPI links are never flagged. Known limitation:
  bare `ssh` URLs without a `.git` marker may evade detection.
- Tests: 4 new cases in `tests/test_guardrails_dec2026.py` (pinned SHA/tag refs
  pass; moving-branch and ref-less URLs flag; lockfile moving-branch flags;
  lockfile commit-rev passes).

### Notes

- Suite: **156 passed** (was 152); ruff (`E,W,F,I,B,S`) clean.
- Motivation: companion-app de-vendoring effort — codifies the
  "immutable refs only" pinning discipline whose absence caused weeks of
  policy/runtime drift.

## [0.2.0] - 2026-12-25

De-vendoring Phase 2: absorb the shared governance features that had drifted
into the companion app's vendored copy, so `quality-gate` is once again the
canonical superset consumers can pin against.

### Added

- `quality_gate.ai_governance.soc2_hipaa` — deterministic SOC-2 Common
  Criteria (CC6.1, CC6.6, CC7.1, CC8.1) and HIPAA Security Rule
  (164.312(a)/(b)/(c)/(e)) control validators: 9 composable
  `(passed, detail)` rules, a rule registry, `evaluate_rule()`, and a
  signature-aware `evaluate_all()`. Pure stdlib; no framework coupling.
- `run_governance_gate()` now accepts optional SOC-2/HIPAA control-context
  keyword arguments (`session_idle_seconds`, `max_session_idle_seconds`,
  `caller_id`, `user_roles`, `empty_roles_short_circuit`, `endpoint_urls`,
  `audit_events`, `provenance_events`, `expected_patch_sha256`,
  `actual_patch_sha256`, `webhook_urls`, `text_for_phi_pii_check`,
  `require_redacted`) and emits `target_type="control"` results; failing
  controls flip the overall gate verdict. Rules whose context inputs are
  absent skip silently, matching the existing adapter/model rule pattern.
- `tests/test_soc2_hipaa_controls.py` — 47 tests covering every rule, both
  dispatchers, registry completeness, and `run_governance_gate` integration.

### Changed

- `ai_governance.rules.evaluate_all` upgraded to `inspect.signature`-based
  context filtering: rules with heterogeneous parameter sets can now be
  evaluated from a single combined context; rules with missing required
  inputs are skipped deterministically (previously relied solely on
  `TypeError` swallowing).
- `InvestigationGuardrails.consume_tokens` enforces the configured token
  budget internally when no external `TokenCircuitBreaker` is injected.
  Previously fail-open: it returned `True` unconditionally without a breaker.
- `ai_governance.validators.SKIP_DIRS` extended with `.pytest_tmp`,
  `.pytest_cache`, and `.ruff_cache` so ephemeral test artifacts never
  enter static-scan trees.

### Fixed

- Top-level `quality_gate/__init__.py` now imports `RULE_REGISTRY`: it was
  advertised in `__all__` but never bound, so `from quality_gate import *`
  raised `AttributeError`.

### Notes

- Suite: **152 passed** (was 105); ruff (`E,W,F,I,B,S`) clean.
- Companion-app pin bumps to this release remain human-gated per consumer
  dependency doctrine (atomic four-surface bump); vendored copies in
  downstream repos stay transitional until their Phase-3 removal.
