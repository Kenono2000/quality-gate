# quality-gate
Centralized multi-language pre-commit, CI, and AI-agent runtime guardrail toolkit (`quality_gate/`).
## Implemented Modules
- `quality_gate/pipeline.py`: `QualityControlPipeline`, `ScopeGuard`, secret/conflict checks, Ruff/Dart hooks, SARIF 2.1.0, and `QualityProofAttestation`.
- `quality_gate/guardrails.py`: Thread-safe `SlidingWindowRateLimiter`, `TokenCircuitBreaker` (with emergency kill switch), and `StaticPolicyScanner` (AST + unsafe deserialization + secret checks).
- `quality_gate/access_control.py`: `RolePolicy` fail-closed (`deny_by_default=True`) role sanitization and evaluation.
- `quality_gate/audit.py`: Thread-safe `AuditLogger` emitting SHA-256 hash-chained `AuditEvent` JSONL records with persistent chain resumption across restarts.
- `quality_gate/cli.py`: `quality-gate` CLI supporting `--staged`, `--commit`, `--diff-base`, `--allow-prefix`, `--prove`, `--json`, and `--sarif`.
## Planned AI Agent Guardrail Improvements
1. **Runtime Tool PEP (`guardrails.py`):** Add pre/post tool-call enforcement normalizing paths/URLs (SSRF & traversal defense) and sanitizing untrusted outputs.
2. **Policy-as-Code (`guardrails.py`, `pipeline.py`):** Externalize rules into a versioned YAML/JSON policy bundle, pin `policy_hash` into `QualityProofAttestation`, and surface `inline_suppressions_count`.
3. **Impact-Tiered RBAC & Argument-Bound HITL (`access_control.py`):** Extend `AccessDecision` with `REQUIRE_APPROVAL`, provenance/taint escalation, and `args_sha256` pinning with fail-closed timeout.
4. **OTel Correlation (`audit.py`):** Record `policy_hash` and `trace_id`/`span_id` per `AuditEvent`.
