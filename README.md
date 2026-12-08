# quality-gate
Centralized multi-language pre-commit, CI, and AI-agent runtime guardrail toolkit (`quality_gate/`).
## Setup in a New Repository
### 1. Pre-Commit Hook (Recommended)
Add `quality-gate` to `.pre-commit-config.yaml` in your target repository:
```yaml
repos:
  - repo: https://github.com/your-org/quality-gate
    rev: v0.1.0
    hooks:
      - id: quality-gate
```
Install the hook:
```bash
pre-commit install
```
### 2. Local or CI Installation
Requires Python `>=3.10`. Install with optional Python linting (`ruff>=0.4.0`):
```bash
pip install "quality-gate[python] @ git+https://github.com/your-org/quality-gate.git"
```
For local editable development:
```bash
pip install -e ".[dev]"
```
### 3. CLI and CI Usage
Run against staged files with proof attestation:
```bash
quality-gate --staged --prove .pytest_cache/quality_proof.json
```
Run in CI against a base branch and emit SARIF 2.1.0:
```bash
quality-gate --diff-base origin/main --sarif results.sarif
```
## Implemented Modules
- `quality_gate/pipeline.py`: `QualityControlPipeline`, `ScopeGuard`, secret/conflict checks, Ruff/Dart hooks, SARIF 2.1.0, and `QualityProofAttestation`.
- `quality_gate/guardrails.py`: Thread-safe `SlidingWindowRateLimiter`, `TokenCircuitBreaker` (with emergency kill switch), and `StaticPolicyScanner` (AST + unsafe deserialization + secret checks).
- `quality_gate/access_control.py`: `RolePolicy` fail-closed (`deny_by_default=True`) role sanitization and evaluation.
- `quality_gate/audit.py`: Thread-safe `AuditLogger` emitting SHA-256 hash-chained `AuditEvent` JSONL records with persistent chain resumption across restarts.
- `quality_gate/cli.py`: `quality-gate` CLI supporting `--staged`, `--commit`, `--diff-base`, `--allow-prefix`, `--prove`, `--json`, and `--sarif`.
## Enforced Rules and Guardrails
- **AST Static Analysis:** Blocks unsafe dynamic execution (`exec`, `eval`, `__import__`) and unsafe deserialization.
- **Secret and Conflict Checks:** Scans staged or diffed files for hardcoded credentials/secrets and unresolved merge conflict markers.
- **Multi-Language Lint and Scope:** Runs Ruff (Python) and Dart checks, enforcing `ScopeGuard` (`--allow-prefix`) path boundaries and verifiable `QualityProofAttestation` / SARIF 2.1.0 output.
- **Fail-Closed RBAC and Audit:** Enforces `RolePolicy` (`deny_by_default=True`) role sanitization and emits SHA-256 hash-chained `AuditEvent` JSONL records.
## Planned AI Agent Guardrail Improvements
1. **Runtime Tool PEP (`guardrails.py`):** Add pre/post tool-call enforcement normalizing paths/URLs (SSRF & traversal defense) and sanitizing untrusted outputs.
2. **Policy-as-Code (`guardrails.py`, `pipeline.py`):** Externalize rules into a versioned YAML/JSON policy bundle, pin `policy_hash` into `QualityProofAttestation`, and surface `inline_suppressions_count`.
3. **Impact-Tiered RBAC & Argument-Bound HITL (`access_control.py`):** Extend `AccessDecision` with `REQUIRE_APPROVAL`, provenance/taint escalation, and `args_sha256` pinning with fail-closed timeout.
4. **OTel Correlation (`audit.py`):** Record `policy_hash` and `trace_id`/`span_id` per `AuditEvent`.
