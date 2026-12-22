# 🛡️ quality-gate
**One-liner:** A policy-as-code toolkit that enforces security and quality guardrails at **pre-commit, in CI, and inside the AI-agent runtime**.
> Companion app: [`enterprise-rag-pgvector-rbac`](../enterprise-rag-pgvector-rbac/README.md) consumes these contracts, AST policy, and governance pipeline.
## Why it exists
Security rules shouldn't live in someone's head or only in a wiki. `quality-gate` makes them **executable and unskippable** at three points:
1. **Commit time** (pre-commit hook) — fast, diff-only checks.
2. **CI** (GitHub Actions + SARIF) — blocks PRs with findings.
3. **Agent runtime** — validates an AI agent's actions/tools before they run.
## Quick start
```bash
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git"
quality-gate --staged --prove .pytest_cache/quality_proof.json   # pre-commit + proof
quality-gate --diff-base origin/main --sarif results.sarif       # CI + SARIF
quality-gate --stdin --stdin-path app/auth.py                    # validate an agent patch before writing
quality-gate --maturity .                                        # score repo across 8 AMM pillars
```
**Exit codes:** `0` pass · `1` blocking findings · `2` config/policy error.
## What it checks
- **AST static analysis** — blocks `eval`, `exec`, `pickle`, unsafe `yaml.load`, and alias-import bypasses.
- **Secrets & hygiene** — hardcoded credentials, merge-conflict markers, secret suppression (`SUPPRESS-001`).
- **SQL / Compose safety** — `COPY FROM PROGRAM`, exposed DB ports, hardcoded passwords.
- **Supply chain** — flags compromised/vulnerable packages (e.g. `orjson<=3.13.0`, `langgraph` CVEs) across `uv.lock` / `requirements*.txt` / `pyproject.toml`.
- **Scope guard** — blocks edits outside an allowed path prefix.
- **Linters** — Ruff (`E,W,F,I,B,S`), with Dart hook.

**Why it's fast at commit time:** **diff-hunk scoping** (`git diff -U0`) scans only changed lines, skips large/minified/vendored files, and runs checks in parallel. Whole-file mode is still available.
## AI agent runtime guardrails
| Control | What it does |
|---|---|
| `RuntimeToolPEP` | Pre-tool-call enforcement: SSRF/egress allowlist, workspace path jail, shell/MCP/OAuth/CSRF checks, output sanitization. |
| `PolicyBundle` | Fail-closed JSON policy pinned by SHA-256 `policy_hash` (`blocked_packages`, `allowed_models`, `deny_by_default`, …). |
| `RolePolicy` | Fail-closed RBAC (`deny_by_default=True`), strict `UserClaims`, `AgentIdentity` authority checks. |
| `ApprovalToken` | HMAC-signed, single-use nonce, TTL-bound, `args_sha256`-pinned HITL approvals (no self-approval). |
| `AuditLogger` | SHA-256 hash-chained audit events + compliance evidence export. |
| Rate limiter + token circuit breaker | Caps frequency and token spend; emergency kill switch. |
| `AgentLoopGuard` | Step cap and repeated-tool-call breaker. |
| CBAC | Capability-Based Access Control — read-only tool scoping during untrusted/tainted phases. |
| Model Selection Guard | `validate_model_selection()` enforces PolicyBundle model allowlist/blocklist, fallback visibility (`user_visible`, `opt_in_approved`), and release-age cooling-off (`min_model_release_age_days`). |
| HITL Approval Audit | `ApprovalToken` + `RolePolicy.verify_approval()` — HMAC-signed, single-use nonce, TTL-bound, `args_sha256`-pinned, no self-approval, multi-approver enforcement. |
| Human Override Telemetry | `AuditLogger.record_human_override()` — NIST SI RMF 2.0 (`SP 2400-101.ipd`) human-override events with decision, reason, policy hash, principal, and trace context. |
| Model Fallback Audit | `AuditLogger.record_model_fallback()` — blocks silent model downgrades, requires opt-in for downgrades, records original/effective model + reason code. |
| Approval Fatigue Metrics | `AuditLogger.approval_fatigue_metrics()` — detects HITL rubber-stamping via override rate thresholding. |
| Compliance Evidence Export | `AuditLogger.export_compliance_evidence()` — tamper-evident hash-chain summary for EN 18286 / ISO/IEC 42001 / NIST SP 2400 / EU CRA. |

## AI governance package (`quality_gate.ai_governance`)
Importable layer mapping controls to **NIST AI RMF / ISO/IEC 42001 / EU CRA**:
- `contracts.py` — `VectorSearchProvider` protocol
- `schemas.py` — strict `extra="forbid"` models
- `rbac.py` — `sanitize_roles_for_query()` + parameterized RBAC SQL builder
- `prompt_injection.py` — prompt-injection guard + PII redaction
- `ast_policy.py` — zero dynamic execution scanner
- `human_in_the_loop.py` — step/time/token budgets + approval gates
- `pipeline.py` — `run_governance_gate()` for CLI/CI
## Maturity scoring
`AutonomyMaturityEvaluator` scores any repo Level 1–5 across 8 pillars (lint/type config, tests, docs, sandbox, observability, security automation, …).
## Reusable agent plugin
`.agents/plugins/python-standards/` bundles rules, skills/templates, and a `PostToolUse` Ruff hook. Consumers register it via `.agents/plugins.json`.
## Testing
- `python -m pytest tests/ -q` → **75/75 passed**.
- `ruff check --select E,W,F,I,B,S quality_gate/ tests/` → exit 0.
- CLI `--prove` writes a passing `QualityProofAttestation`.
## Status: implemented vs planned
- **Live today:** pipeline, guardrails, access_control, audit, governance, rag_guardrails, maturity, standards_validator, cli.
- **Planned (not yet built):** Docker sandbox worker (`agent_worker.py`), OS/tool broker (`broker.py`), egress proxy (`proxy.py`), `guardrail_addon.py`, MCP Broker Mode.
## Interview Q&A
| Question | Answer |
|---|---|
| How is pre-commit fast enough? | Diff-hunk scoping + skip big/vendored files + parallel execution. |
| How do you stop an agent weakening its own guardrails? | Fail-closed defaults, strict allowlists, policy pinned by hash, and patches validated before write. |
| What's CBAC? | Capability-Based Access Control — read-only tools during tainted/untrusted phases. |
| How is a human approval protected? | HMAC signature + single-use nonce + TTL + args-hash pinning + no self-approval. |
| What's the split with the RAG repo? | `quality-gate` is the shared policy/contract layer; the RAG repo imports and enforces it. |

## Key numbers
Exit codes `0/1/2` · SARIF 2.1.0 output · **75/75 tests pass** · policy pinned by SHA-256 `policy_hash`.
