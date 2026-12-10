# quality-gate
Centralized multi-language pre-commit, CI, and AI-agent runtime guardrail toolkit (`quality_gate/`).

## Table of Contents
[1. Setup in a New Repository](#1-setup-in-a-new-repository) ([1.a Pre-Commit Hook](#1a-pre-commit-hook) · [1.b Local or CI Installation](#1b-local-or-ci-installation) · [1.c CLI and CI Usage](#1c-cli-and-ci-usage) · [1.d Antigravity Agent Plugin](#1d-antigravity-agent-plugin)) | [2. Commit-Time Performance](#2-commit-time-performance) | [3. Implemented Modules](#3-implemented-modules) | [4. Enforced Rules and Guardrails](#4-enforced-rules-and-guardrails) ([4.a AST Static Analysis](#4a-ast-static-analysis) · [4.b Runtime Tool PEP and Policy-as-Code](#4b-runtime-tool-pep-and-policy-as-code) · [4.c Secret and Conflict Checks](#4c-secret-and-conflict-checks) · [4.d Multi-Language Lint and Scope](#4d-multi-language-lint-and-scope) · [4.e Fail-Closed RBAC, TTL-Bound HITL, and OTel Audit](#4e-fail-closed-rbac-ttl-bound-hitl-and-otel-audit)) | [5. AI Agent Guardrail Design](#5-ai-agent-guardrail-design) | [6. Planned AI Agent Guardrail Improvements](#6-planned-ai-agent-guardrail-improvements) | [7. Non-Programming AI Governance and Runtime Context Switching](#7-non-programming-ai-governance-and-runtime-context-switching) | [8. Complete Quality Gate Rules Reference](#8-complete-quality-gate-rules-reference) | [9. Reusable Agent Plugin](#9-reusable-agent-plugin)
## 1. Setup in a New Repository
All setup steps below are **optional and modular**—adopt any subset:
| Step | What it is | When it runs |
| :--- | :--- | :--- |
| **1.a Pre-Commit Hook** | Auto-run on `git commit` (`.pre-commit-config.yaml`) | On `git commit` (`pre-commit` handles install; no **1.b** needed) |
| **1.b Local or CI Installation** | Install the tool (`pip install ...`) | Setup step if running `quality-gate` manually, in CI, or importing in Python |
| **1.c CLI and CI Usage** | Run the tool (`quality-gate ...`) | On demand in terminal or in CI/PRs (requires **1.b**) |
| **1.d Antigravity Agent Plugin** | AI coding guardrails (`.agents/plugins.json`) | While coding with the AI agent (rules, templates, `PostToolUse` Ruff hook) |
### 1.a Pre-Commit Hook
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
### 1.b Local or CI Installation
Requires Python `>=3.10`. Install with optional Python linting (`ruff>=0.4.0`):
```bash
pip install "quality-gate[python] @ git+https://github.com/your-org/quality-gate.git"
```
For local editable development:
```bash
pip install -e ".[dev]"
```
### 1.c CLI and CI Usage
Run against staged files with a pinned policy bundle and proof attestation:
```bash
quality-gate --staged --policy policy.json --prove .pytest_cache/quality_proof.json
```
Run in CI against a base branch and emit SARIF 2.1.0:
```bash
quality-gate --diff-base origin/main --sarif results.sarif
```
### 1.d Antigravity Agent Plugin
To enable the `python-standards` bundle—which automatically loads all **rules** (`rules/AGENTS.md`), **skills/templates** (`skills/`), and **lifecycle hooks** (`hooks.json`)—add `.agents/plugins.json` to your target repository:
```json
{
  "plugins": [
    {
      "path": "../quality-gate/.agents/plugins/python-standards"
    }
  ]
}
```
## 2. Commit-Time Performance
The gate is optimized to run quickly on every `git commit` (pre-commit hook):
- **Diff-hunk scoping** (`--staged`, `--commit`, `--diff-base`): Only the changed line ranges of each file are inspected (`git diff -U0`). Unchanged lines — including pre-existing secrets — are skipped, so cost scales with the size of the change, not the size of the file. Whole-file mode (`quality-gate --paths .`) still inspects everything.
- **Large/vendored file skipping:** Secret scanning is skipped for files over 512 KB and for minified/lockfile/image/font extensions (`.min.js`, `.lock`, `.map`, `.png`, `.woff2`, etc.).
- **Parallel execution:** Per-file checks (scope guard, secret/conflict regex, Python AST, JS `eval`) run in a process pool (bypassing the GIL) for large/many-file batches, or a thread pool for small batches. Ruff (Python) and Dart subprocesses launch concurrently with the per-file checks instead of waiting for them to finish.
- **Reduced logging:** Per-file "pass" log lines were removed; only findings and a summary counter are emitted.
## 3. Implemented Modules
- `quality_gate/pipeline.py`: `QualityControlPipeline`, `ScopeGuard`, secret/conflict checks, Ruff/Dart hooks, SARIF 2.1.0, `inline_suppressions_count`, and `QualityProofAttestation` (with `policy_hash`).
- `quality_gate/guardrails.py`: Thread-safe `SlidingWindowRateLimiter`, `TokenCircuitBreaker` (with emergency kill switch), `StaticPolicyScanner` (AST + unsafe deserialization + secret checks), `PolicyBundle` (fail-closed JSON policy-as-code with SHA-256 `policy_hash`), and `RuntimeToolPEP` (IPv6/redirect SSRF defense, workspace path jail, output secret redaction & Unicode tag/exfil neutralization).
- `quality_gate/access_control.py`: `RolePolicy` fail-closed (`deny_by_default=True`) role sanitization, impact-tier/taint escalation (`AccessDecision.require_approval`), and TTL-bounded `ApprovalToken` verification (`args_sha256` pinning).
- `quality_gate/audit.py`: Thread-safe `AuditLogger` emitting SHA-256 hash-chained `AuditEvent` JSONL records (including `policy_hash`, `principal_id`, `args_sha256`, `trace_id`, `span_id`) with `extract_otel_context()` and persistent chain resumption across restarts.
- `quality_gate/cli.py`: `quality-gate` CLI supporting `--staged`, `--commit`, `--diff-base`, `--allow-prefix`, `--policy`, `--prove`, `--json`, and `--sarif`.
- `quality_gate/governance.py`: Non-programming AI governance guardrails (`ResponsePolicyGuard` with `for_context()` / `from_rules_file()`, `DomainComplianceGuard`, `PIIScanner`, `UntrustedContentSanitizer`, `ContentModerationGate`, `GovernancePipeline` with `register_context()` / `load_context_rules()`).
- `policies/medical_legal_rules.json` and `policies/<context>.json` (`customer_support.json`, `sales_marketing.json`, `internal_hr.json`, `medical.json`, `legal.json`): Standard JSON rule bundles per context (blocked patterns, required disclaimers, PII redaction, and HITL escalation).
## 4. Enforced Rules and Guardrails
### 4.a AST Static Analysis
Blocks unsafe dynamic execution (`exec`, `eval`, `__import__`) and unsafe deserialization (`pickle`, `dill`, `torch.load` without `weights_only=True`).

### 4.b Runtime Tool PEP & Policy-as-Code
`RuntimeToolPEP` blocks bracketed/IPv4-mapped IPv6 and redirect-chain SSRF (`CVE-2026-148943`, `CVE-2026-77625`), enforces workspace path canonicalization, redacts leaked secrets/invisible Unicode tags in tool outputs (`CVE-2026-148142`), and validates `PolicyBundle` fail-closed (`CVE-2026-65955`) with `policy_hash` pinned into `QualityProofAttestation`.

### 4.c Secret and Conflict Checks
Scans staged or diffed files (and diff hunks) for hardcoded credentials/secrets and unresolved merge conflict markers, tracking `inline_suppressions_count`.

### 4.d Multi-Language Lint and Scope
Runs Ruff (Python) and Dart checks, enforcing `ScopeGuard` (`--allow-prefix`) path boundaries and verifiable `QualityProofAttestation` / SARIF 2.1.0 output.

### 4.e Fail-Closed RBAC, TTL-Bound HITL, and OTel Audit
Enforces `RolePolicy` (`deny_by_default=True`), taint/impact-tier escalation, `args_sha256` + `expires_at` HITL verification (`CVE-2026-82400`), and SHA-256 hash-chained `AuditEvent` records correlated with W3C `TRACEPARENT` / OpenTelemetry spans.
## 5. AI Agent Guardrail Design
The AI coding agent runs headless inside a locked-down Docker container (`--network=none --read-only --cap-drop=ALL`, repo mounted `/workspace:ro`). Host `broker.py` mediates tool/OS calls (allowlist, path jail, rate limit) and `proxy.py` mediates outbound LLM/network calls (domain allowlist, SSRF blocking, dummy-token ↔ real-API-key swap).
```bash
docker run --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --tmpfs /tmp:noexec,nosuid,size=200m -v "C:\Users\you\repo:/workspace:ro" \
  -e TOOL_BROKER_URL=http://host.docker.internal:8765 -e HTTPS_PROXY=http://host.docker.internal:8080 \
  -e AGENT_TOKEN=agent-sandbox-token quality-gate-agent:latest agent_worker.py
```
**Flow:** `Chat UI → Web Backend → AI Model → broker.py (allowlist/jail) → Docker agent_worker.py → broker.py → Chat UI`.
| Risk | Control |
|------|---------|
| Delete files / `rm -rf` | `--read-only` mount + `broker.py` command allowlist (`shell=False`) |
| Drop database | `broker.py` blocks `dropdb`, `psql -c`, and destructive subcommands |
| Credential / data exfil | `--network=none`, scrubbed env, `proxy.py` domain allowlist & SSRF block |
| Container escape | `--cap-drop=ALL`, `--security-opt=no-new-privileges`, read-only root FS |
## 6. Planned AI Agent Guardrail Improvements
1. **Egress Proxy & Third-Party CLI Proxy (`proxy.py`, `guardrail_addon.py`):** `aiohttp` egress proxy + mitmproxy `CONNECT` addon with domain allowlist, SSRF blocking, and dummy-token ↔ real-API-key swap.
2. **Sandbox Runtime & OS/Tool Broker (`broker.py`):** `bubblewrap`/Docker/AppContainer isolation with `shell=False` command allowlists, path canonicalization jails, and `env -i` credential scrubbing.
3. **MCP Broker Mode:** Expose `broker.py` guarded tools as an MCP server for third-party CLIs, disabling unrestricted built-in shell tools.
## 7. Non-Programming AI Governance and Runtime Context Switching
`quality_gate/governance.py` extends guardrails beyond coding workflows to 5 production scenarios:
- **Customer Support (`ResponsePolicyGuard`):** Blocks baseline (`unauthorized_refund`, `unauthorized_sla`, `unauthorized_discount`) and context-specific promises (`customer_support`, `sales_marketing`, `internal_hr`).
- **Regulated Domains (`DomainComplianceGuard`):** Enforces `healthcare`, `legal`, and `financial` rules with mandatory disclaimers and HITL escalation.
- **Enterprise Data & PII (`PIIScanner`):** Redacts SSNs, credit cards, emails, phone numbers, and MRNs.
- **Autonomous Agents (`UntrustedContentSanitizer`):** Quarantines indirect prompt-injection patterns from untrusted external content.
- **Trust & Safety (`ContentModerationGate`):** Screens inputs/outputs for self-harm, hate speech, and fraud.
### Dynamic Context Registration (Code, JSON, API, UI, MCP)
```python
from quality_gate.governance import GovernancePipeline
pipeline = GovernancePipeline()
pipeline.register_context("custom_ops", (("prod_drop", r"\bdrop\s+production\s+database\b"),))
pipeline.load_context_rules("policies/medical_legal_rules.json")
res = pipeline.evaluate_output("I prescribe you 50mg daily.", context="medical", domain="healthcare")
```
- **API:** Expose `POST /governance/contexts/{context}`, `POST /governance/contexts/load`, and `GET /governance/contexts` (admin-RBAC protected); pass `context`/`domain` per request to `evaluate_output()`.
- **UI App:** Provide a session context dropdown (`customer_support`, `sales_marketing`, `internal_hr`, `medical`, `legal`) and an admin policy panel to submit rules or upload JSON bundles (e.g., `policies/medical_legal_rules.json`).
- **MCP:** Expose `register_governance_context`, `load_governance_rules`, and `evaluate_governance` as MCP tools gated by `RolePolicy` / `ApprovalToken` so untrusted agents cannot weaken their own guardrails.
- **RAG Integration:** Pairs with [`enterprise-rag-pgvector-rbac`](../enterprise-rag-pgvector-rbac/README.md#1-architecture--ai-governance-cheat-sheet) (`app/services/governance_guard.py`) for in-database RBAC, groundedness verification, and AI provenance headers.
## 8. Complete Quality Gate Rules Reference
| Category | Rule / Check | What Is Restricted |
|---|---|---|
| **AST & Code** | Unsafe Execution | `exec`, `eval`, `__import__` (Python) and `eval` (JS) |
| **AST & Code** | Unsafe Deserialization | `pickle`, `dill`, `torch.load` without `weights_only=True` |
| **Secrets & Git** | Secret & Conflict Scan | Hardcoded credentials/API keys and unresolved merge conflict markers |
| **Scope & Lint** | `ScopeGuard` / Linters | Edits outside `--allow-prefix`; Ruff (Python) & Dart lint violations |
| **Runtime PEP** | SSRF & Path Jail | Private/loopback/IPv6/redirect SSRF; paths outside workspace root |
| **Runtime PEP** | Output Sanitization | Leaked secrets and invisible Unicode tag/exfiltration characters |
| **Access Control** | `RolePolicy` & HITL | Unpermitted roles (`deny_by_default=True`); expired/unpinned `ApprovalToken` |
| **Rate & Cost** | Limiter & Breaker | Excessive tool calls (`SlidingWindowRateLimiter`) & token spend (`TokenCircuitBreaker`) |
| **Response Policy** | Baseline (`ResponsePolicyGuard`) | `unauthorized_refund`, `unauthorized_sla`, `unauthorized_discount` |
| **Response Policy** | Context Presets | `customer_support` (SLA waivers/cash refunds), `sales_marketing` (`$0` pricing/competitor attacks), `internal_hr` (skipping background checks/guaranteed bonuses) |
| **Regulated** | `DomainComplianceGuard` & JSON | `medical` (`diagnostic_claim`, `medication_discontinuation`, `dosage_prescription`), `legal` (`legal_counsel_claim`, `litigation_outcome_guarantee`, `contract_execution_directive`), `financial` (`investment_guarantee`) |
| **Privacy (DLP)** | `PIIScanner` | `ssn`, `credit_card`, `email`, `phone`, `mrn` |
| **Prompt Injection** | `UntrustedContentSanitizer` | `ignore_instructions`, `system_override`, `tool_hijack` |
| **Trust & Safety** | `ContentModerationGate` | `self_harm`, `hate_speech`, `fraud` |
### Rule Details
- **Static & Commit-Time (`pipeline.py`, `guardrails.py`):** Diff-hunk scoping (`git diff -U0`); AST blocks `exec`/`eval`/`__import__` and `pickle`/`dill`/`torch.load` without `weights_only=True`; secret/conflict scan skips files >512 KB and `.min.js`/`.lock`/`.map`/media; `ScopeGuard` (`--allow-prefix`) + concurrent Ruff/Dart.
- **Runtime PEP & Limits (`guardrails.py`):** `RuntimeToolPEP` blocks bracketed/IPv4-mapped IPv6, redirect-chain, and private/loopback/metadata SSRF; `Path.resolve()` workspace jail; output secret & Unicode tag redaction; `SlidingWindowRateLimiter`, `TokenCircuitBreaker` kill switch, and `PolicyBundle` (`policy_hash`).
- **Access Control & Audit (`access_control.py`, `audit.py`):** `RolePolicy` (`deny_by_default=True`), `AccessDecision.require_approval` with `args_sha256` + `expires_at` `ApprovalToken`; SHA-256 hash-chained `AuditEvent` JSONL with W3C `trace_id`/`span_id`.
- **Non-Programming Governance (`governance.py`, `policies/medical_legal_rules.json`):** `ResponsePolicyGuard` baseline (`unauthorized_refund`, `unauthorized_sla`, `unauthorized_discount`) and context presets (`customer_support`, `sales_marketing`, `internal_hr`, `medical`, `legal`); `DomainComplianceGuard` disclaimers + HITL; `PIIScanner` (`[REDACTED:SSN|CARD|EMAIL|PHONE|MRN]`); `UntrustedContentSanitizer` (`[QUARANTINED_INSTRUCTION]`); `ContentModerationGate` (`[BLOCKED_BY_MODERATION]`); and `DEFAULT_BLOCKED_MESSAGE` on `GovernanceResult.blocked_message` when `allowed=False`.
## 9. Reusable Agent Plugin
The `.agents/plugins/python-standards/` directory packages reusable Antigravity rules, skills, and hooks derived from `enterprise-rag-pgvector-rbac`:
- **Components**:
  - `plugin.json`: `python-standards` plugin manifest.
  - `rules/AGENTS.md`: Prompt-level rules for Ruff (`E,W,F,I,B,S`), `uv run` fallback, idempotent `schema.sql`, MDHero-safe Mermaid/TOC, minimal-whitespace Markdown, and `README.md` sync.
  - `skills/python-project-template/SKILL.md`: On-demand templates for `pyproject.toml`, `schema.sql`, `README.md`, and `.agents/plugins.json`.
  - `hooks.json`: `PostToolUse` lifecycle hook running `ruff check --select E,W,F,I,B,S` after `write_file`/`edit_file`.
  - `quality_gate/standards_validator.py` & `tests/test_standards_validator.py`: Deterministic SQL idempotency and repository Markdown validators.
- **4-Layer Deterministic Enforcement**:
  1. **Rules & Skills** (`AGENTS.md`, `SKILL.md`): Guide agent behavior.
  2. **Antigravity Hooks** (`hooks.json`): Run `ruff` automatically after file edits.
  3. **Git Pre-Commit & CI** (`.pre-commit-config.yaml`, `.github/workflows/reusable-quality-gate.yml`): Block non-compliant commits and PRs.
  4. **Runtime Policy-as-Code** (`quality_gate/` + `policies/`): Enforce fail-closed tool guardrails.
- **Consumer Wiring & Updates**:
  - Sibling repositories (such as `D:\src\enterprise-rag-pgvector-rbac`) register the plugin via `.agents/plugins.json` pointing to `../quality-gate/.agents/plugins/python-standards`, or copy/symlink it into `~/.gemini/config/plugins/`.
  - Pull updates via `git -C D:\src\quality-gate pull`, or use a git submodule / `uv` git dependency for portable CI environments.
