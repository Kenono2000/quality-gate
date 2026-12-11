# Modules, Enforced Guardrails, and Rules Reference
[Back to README](../../README.md)
## 1. Implemented Modules
- `quality_gate/pipeline.py`: `QualityControlPipeline`, `ScopeGuard`, secret/conflict checks, Ruff/Dart hooks, SARIF 2.1.0, `inline_suppressions_count`, and `QualityProofAttestation` (with `policy_hash`).
- `quality_gate/guardrails.py`: Thread-safe `SlidingWindowRateLimiter`, `TokenCircuitBreaker` (with emergency kill switch), `StaticPolicyScanner` (AST + unsafe deserialization + `orjson` block + secret checks), `DependencySupplyChainScanner` (`uv.lock`/`requirements*.txt`/`pyproject.toml` scan for `orjson<=3.13.0` and `zotero-mcp-server` `0.18.1`/`0.18.2`), `PolicyBundle` (fail-closed JSON policy-as-code with SHA-256 `policy_hash`), and `RuntimeToolPEP` (IPv6/redirect/public-relay SSRF defense, shell `${var@P}`/chaining guard, workspace path jail, output secret redaction & Unicode tag/exfil neutralization).
- `quality_gate/access_control.py`: `RolePolicy` fail-closed (`deny_by_default=True`) role sanitization, impact-tier/taint escalation (`AccessDecision.require_approval`), and TTL-bounded `ApprovalToken` verification (`args_sha256` pinning).
- `quality_gate/audit.py`: Thread-safe `AuditLogger` emitting SHA-256 hash-chained `AuditEvent` JSONL records (including `policy_hash`, `principal_id`, `args_sha256`, `trace_id`, `span_id`), `record_human_override()` / `override_stats()` (`NIST SP 2400-101.ipd`), `extract_otel_context()`, and persistent chain resumption across restarts.
- `quality_gate/cli.py`: `quality-gate` CLI supporting `--staged`, `--commit`, `--diff-base`, `--allow-prefix`, `--policy`, `--prove`, `--json`, and `--sarif`.
- `quality_gate/governance.py`: Non-programming AI governance guardrails (`ResponsePolicyGuard` with `for_context()` / `from_rules_file()`, `DomainComplianceGuard`, `PIIScanner`, `UntrustedContentSanitizer`, `ContentModerationGate`, `GovernancePipeline` with `register_context()` / `load_context_rules()`).
- `policies/medical_legal_rules.json` and `policies/<context>.json` (`customer_support.json`, `sales_marketing.json`, `internal_hr.json`, `medical.json`, `legal.json`): Standard JSON rule bundles per context (blocked patterns, required disclaimers, PII redaction, and HITL escalation).
## 2. Enforced Rules and Guardrails
### 2.a AST Static Analysis
Blocks unsafe dynamic execution (`exec`, `eval`, `__import__`) and unsafe deserialization (`pickle`, `dill`, `torch.load` without `weights_only=True`).
### 2.b Runtime Tool PEP and Policy-as-Code
`RuntimeToolPEP` blocks bracketed/IPv4-mapped IPv6 and redirect-chain SSRF (`CVE-2026-148943`, `CVE-2026-77625`), enforces workspace path canonicalization, redacts leaked secrets/invisible Unicode tags in tool outputs (`CVE-2026-148142`), and validates `PolicyBundle` fail-closed (`CVE-2026-65955`) with `policy_hash` pinned into `QualityProofAttestation`.
### 2.c Secret and Conflict Checks
Scans staged or diffed files (and diff hunks) for hardcoded credentials/secrets and unresolved merge conflict markers, tracking `inline_suppressions_count`.
### 2.d Multi-Language Lint and Scope
Runs Ruff (Python) and Dart checks, enforcing `ScopeGuard` (`--allow-prefix`) path boundaries and verifiable `QualityProofAttestation` / SARIF 2.1.0 output.
### 2.e Fail-Closed RBAC, TTL-Bound HITL, and OTel Audit
Enforces `RolePolicy` (`deny_by_default=True`), taint/impact-tier escalation, `args_sha256` + `expires_at` HITL verification (`CVE-2026-82400`), and SHA-256 hash-chained `AuditEvent` records correlated with W3C `TRACEPARENT` / OpenTelemetry spans.
## 3. Complete Quality Gate Rules Reference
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
| **Prompt Injection** | `UntrustedContentSanitizer` | `ignore_instructions`, `system_override`, `tool_hijack`, `hidden_html_context`, `html_comment_directive` |
| **Supply Chain** | `DependencySupplyChainScanner` | Unpatched `orjson<=3.13.0` (`CVE-2026-120505`/`120506`) & compromised `zotero-mcp-server` `0.18.1`/`0.18.2` |
| **Shell & Egress** | `RuntimeToolPEP` | Shell `${var@P}`/`$()`/chaining (`CVE-2026-149833`) & unallowlisted public egress relays |
| **Trust & Safety** | `ContentModerationGate` | `self_harm`, `hate_speech`, `fraud` |
### Rule Details
- **Static & Commit-Time (`pipeline.py`, `guardrails.py`):** Diff-hunk scoping (`git diff -U0`); AST blocks `exec`/`eval`/`__import__` and `pickle`/`dill`/`torch.load` without `weights_only=True`; secret/conflict scan skips files >512 KB and `.min.js`/`.lock`/`.map`/media; `ScopeGuard` (`--allow-prefix`) + concurrent Ruff/Dart.
- **Runtime PEP & Limits (`guardrails.py`):** `RuntimeToolPEP` blocks bracketed/IPv4-mapped IPv6, redirect-chain, and private/loopback/metadata SSRF; `Path.resolve()` workspace jail; output secret & Unicode tag redaction; `SlidingWindowRateLimiter`, `TokenCircuitBreaker` kill switch, and `PolicyBundle` (`policy_hash`).
- **Access Control & Audit (`access_control.py`, `audit.py`):** `RolePolicy` (`deny_by_default=True`), `AccessDecision.require_approval` with `args_sha256` + `expires_at` `ApprovalToken`; SHA-256 hash-chained `AuditEvent` JSONL with W3C `trace_id`/`span_id`.
- **Non-Programming Governance (`governance.py`, `policies/medical_legal_rules.json`):** `ResponsePolicyGuard` baseline (`unauthorized_refund`, `unauthorized_sla`, `unauthorized_discount`) and context presets (`customer_support`, `sales_marketing`, `internal_hr`, `medical`, `legal`); `DomainComplianceGuard` disclaimers + HITL; `PIIScanner` (`[REDACTED:SSN|CARD|EMAIL|PHONE|MRN]`); `UntrustedContentSanitizer` (`[QUARANTINED_INSTRUCTION]`); `ContentModerationGate` (`[BLOCKED_BY_MODERATION]`); and `DEFAULT_BLOCKED_MESSAGE` on `GovernanceResult.blocked_message` when `allowed=False`.
