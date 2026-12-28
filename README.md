# 🛡️ quality-gate
**One-liner:** A policy-as-code toolkit that enforces security and quality guardrails at **pre-commit, in CI, and inside the AI-agent runtime**.
> Companion app: [`enterprise-rag-pgvector-rbac`](../enterprise-rag-pgvector-rbac/README.md) consumes these contracts, AST policy, and governance pipeline.
## Table of Contents
- [1. Why it exists](#1-why-it-exists)
- [2. Quick start](#2-quick-start)
- [3. What it checks](#3-what-it-checks)
- [4. How standards are validated from changed code](#4-how-standards-are-validated-from-changed-code)
- [5. AI agent runtime guardrails](#5-ai-agent-runtime-guardrails)
- [6. AI governance and guardrails modules](#6-ai-governance-and-guardrails-modules)
- [6.5 Deterministic RAG answer score improvement pipeline](#65-deterministic-rag-answer-score-improvement-pipeline)
- [7. Maturity scoring](#7-maturity-scoring)
- [8. Reusable agent plugin](#8-reusable-agent-plugin)
- [9. Testing](#9-testing)
- [10. Status implemented vs planned](#10-status-implemented-vs-planned)
- [11. Interview Q and A](#11-interview-q-and-a)
- [12. Key numbers](#12-key-numbers)
- [13. Guardrail improvement backlog](#13-guardrail-improvement-backlog)
- [14. Downstream consumption doctrine](#14-downstream-consumption-doctrine)
## 1. Why it exists
Security rules shouldn't live in someone's head or only in a wiki. `quality-gate` makes them **executable and unskippable** at three points:
| Stage | Enforcement | Focus |
|---|---|---|
| Commit time | Pre-commit hook | Fast, diff-only checks |
| CI | GitHub Actions + SARIF | Blocks PRs with findings |
| Agent runtime | `RuntimeToolPEP` | Validates AI-agent actions and tools before execution |
## 2. Quick start
```bash
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@v0.2.0"
quality-gate --staged --prove .pytest_cache/quality_proof.json   # pre-commit + proof
quality-gate --diff-base origin/main --sarif results.sarif       # CI + SARIF
quality-gate --stdin --stdin-path app/auth.py                    # validate an agent patch before writing
quality-gate --maturity .                                        # score repo across 8 AMM pillars
```
**Exit codes:** `0` pass · `1` blocking findings · `2` config/policy error.
## 3. What it checks
| Check | Scope |
|---|---|
| AST static analysis | Blocks `eval`, `exec`, `pickle`, unsafe `yaml.load`, and alias-import bypasses. |
| Secrets and hygiene | Hardcoded credentials, merge-conflict markers, secret suppression (`SUPPRESS-001`). |
| SQL and Compose safety | `COPY FROM PROGRAM`, exposed DB ports, hardcoded passwords. |
| Supply chain | Flags compromised/vulnerable packages (e.g. `orjson<=3.13.0`, `langgraph` CVEs) across `uv.lock`, `requirements*.txt`, and `pyproject.toml`. |
| Immutable-ref detector (v0.2.1) | Blocks `git+…@main`-style moving branch refs, ref-less VCS URLs, and lockfile `branch = "…"` stanzas; requires a 40-hex commit SHA or release tag. |
| Scope guard | Blocks edits outside an allowed path prefix. |
| Multi-language static analysis | Python AST + Ruff (`E,W,F,I,B,S`); JS/TS `eval()` and unseparated `path.startsWith` (`JS-001`/`JS-002`); Dart `dart analyze`; universal secret/conflict/scope checks on any text file (including C#/.NET and Go), plus SQL and Compose safety on matching files. |

**Why it's fast at commit time:** **diff-hunk scoping** (`git diff -U0`) scans only changed lines, skips large/minified/vendored files, and runs checks in parallel. Whole-file mode is still available.
## 4. How standards are validated from changed code
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    A["git changes (.staged / --commit / paths)"] --> B["Collect changed file contents"] --> C["QualityControlPipeline (secrets, AST, language)"] --> D["RuffStandardsGate"] --> E["run_governance_gate (NIST / ISO / EU-CRA / SOC-2 / HIPAA)"] --> F["QualityProofAttestation (exit 0 / 1)"]
    style A fill:#0f1623,stroke:#06b6d4,color:#e2e8f0
    style F fill:#0f1623,stroke:#10b981,color:#e2e8f0
```
Policy-driven configuration via `.quality-gate.yaml`:
```yaml
session_idle_seconds: 900
caller_id: ci-runner
user_roles: [engineer]
endpoint_urls: [https://api.example.com]
webhook_urls: [https://hooks.example.com]
expected_patch_sha256: "..."
actual_patch_sha256: "..."
```
## 5. AI agent runtime guardrails
| Control | What it does |
|---|---|
| `RuntimeToolPEP` | Pre-tool-call enforcement: SSRF/egress allowlist, workspace path jail, shell/MCP/OAuth/CSRF checks, output sanitization. |
| `PolicyBundle` | Fail-closed JSON policy pinned by SHA-256 `policy_hash` (`blocked_packages`, `allowed_models`, `deny_by_default`, …). |
| `RolePolicy` | Fail-closed RBAC (`deny_by_default=True`), strict `UserClaims`, `AgentIdentity` authority checks. |
| `ApprovalToken` | HMAC-SHA256-signed, single-use nonce, TTL-bound, `args_sha256`-pinned HITL approvals (no self-approval). |
| `AuditLogger` | SHA-256 hash-chained audit events + compliance evidence export (`NIST-SI-RMF-2.0`, `NIST-SP-2400-101.ipd`, `EN-18286:2026`, `ISO/IEC-42001`, `EU-CRA-2026`). |
| Rate limiter + token circuit breaker | Caps frequency and token spend; emergency kill switch. |
| `AgentLoopGuard` | Step cap and repeated-tool-call breaker. |
| CBAC | Capability-Based Access Control — read-only tool scoping during untrusted/tainted phases. |
## 6. AI governance and guardrails modules
`quality_gate.ai_governance` maps controls to **NIST AI RMF / ISO/IEC 42001 / EU CRA / SOC-2 / HIPAA**; `AuditLogger` adds `EN-18286:2026` (EU AI Act) evidence export:
- `contracts.py` — `VectorSearchProvider` protocol
- `schemas.py` — strict `extra="forbid"` models
- `rbac.py` — `sanitize_roles_for_prefilter()` + parameterized RBAC SQL builder
- `prompt_injection.py` — prompt-injection guard + PII redaction
- `ast_policy.py` — zero dynamic execution scanner
- `human_in_the_loop.py` — step/time/token budgets + approval gates
- `pipeline.py` — `run_governance_gate()` for CLI/CI
- `soc2_hipaa.py` — deterministic SOC-2 CC6.1/CC6.6/CC7.1/CC8.1 & HIPAA 164.312(a)(b)(c)(e) control validators (9 composable rules) evaluated by `run_governance_gate()`
- `rules.py` / `validators.py` — invariant rules + source-tree scanners (`os.walk` pruning of `SKIP_DIRS`)
- `quality_gate.governance` — top-level: `ResponsePolicyGuard`, `DomainComplianceGuard`, `PIIScanner`, `UntrustedContentSanitizer`, `ContentModerationGate`, and `GovernancePipeline` for inbound/outbound screening
- `quality_gate.rag_guardrails` — top-level: `GroundingGuardrail`, `RAGTriadEvaluator`, `enforce_grounding_gate()`, and `reorder_chunks_extremities()`
- `quality_gate.rag_guardrails.answer_improver` — deterministic RAG answer score-improvement pipeline that post-processes model answers to raise governance quality without LLM regeneration where possible (see section 6.5)
- `policies/*.json` - context presets (`customer_support`, `sales_marketing`, `internal_hr`, `medical`, `legal`) + `medical_legal_rules.json`

### 6.5 Deterministic RAG answer score improvement pipeline

The companion app (`enterprise-rag-pgvector-rbac`) ships `app/rag/answer_improver.py`, a deterministic post-processing pipeline that raises RAG answers toward the governance quality bar without requiring LLM regeneration where possible. It consumes `quality_gate.rag_guardrails` primitives (`GroundingGuardrail`, `RAGTriadEvaluator`, `enforce_grounding_gate`) and runs five ordered passes:

| Step | What it does | Defect class addressed |
|---|---|---|
| **Plumbing-language scrub** | Removes retrieval-plumbing narration ("the context shows…", "according to the authorized context…") | Leaked retrieval metadata in user-facing answers |
| **Quote demotion** | Strips quotation marks from non-verbatim quoted spans; paraphrases stop masquerading as verbatim quotes | Paraphrased scripture/text inside quotation marks |
| **Closing-quote repair** | Closes unterminated double quotation marks | Malformed punctuation |
| **Citation injection** | Appends `[Doc: <Title>, Chunk N]` to verbatim quotes and verbatim text passages (8+ word sliding-window match against context) | Missing mandatory inline citations |
| **Care-note routing** | Appends emotional-distress care note (trusted friend / pastor / counselor) before the closing sentence when the user query shows distress | Unanswered distress disclosure |

Each pass is a pure function over strings + chunk dicts — no LLM calls. The pipeline returns an `ImproveResult` carrying `score_before`, `score_after`, `changes`, `needs_regeneration`, and counters for citations added, quotes demoted, plumbing leaks scrubbed, and care notes appended.

**Regeneration fallback:** When deterministic fixes can't raise the score above threshold (0.90 default), `improve_answer_to_threshold()` returns `needs_regeneration` and `regeneration_prompt()` builds a targeted model re-prompt listing the exact defects (which quotes are non-verbatim, which claims need citations, correct verse text, etc.) so the model can regenerate with explicit correction instructions.

**Router wiring:** All four endpoints (`/query`, `/query/stream` in both `app/api/rag.py` and `app/main.py`) call `_apply_answer_improvement()` after output governance, passing `gate_blocked` so grounding-gate-blocked refusals pass through unchanged.

**Example:** A quoted paraphrase of Philippians 4:11 (`"I am not saying this because I am in need… whatever the circumstances."`) is demoted to plain text, a verbatim match of Philippians 4:11 gets `[Doc: Philippians, Chunk 0]` appended, and a distressed query ("i feel very worthless") gets the care note appended — all deterministically, with zero model latency.

## 7. Maturity scoring
`AutonomyMaturityEvaluator` scores any repo Level 1–5 across 8 pillars (lint/type config, tests, docs, sandbox, observability, security automation, …).
## 8. Reusable agent plugin
`.agents/plugins/python-standards/` bundles rules, skills/templates, and a `PostToolUse` Ruff hook. Consumers register it via `.agents/plugins.json`.
## 9. Testing
| Command | Result |
|---|---|
| `python -m pytest tests/ -q` | **159 passed** (file executor `max_workers` capped to `len(file_meta)` in `quality_gate/pipeline.py`; duplicate `test_cli_prove` removed and synthetic hunk-skip padding trimmed to `5,000` lines; v0.2.0 added the 47-test SOC-2/HIPAA suite `tests/test_soc2_hipaa_controls.py`; v0.2.1 added 4 immutable-ref supply-chain tests). |
| `ruff check --select E,W,F,I,B,S quality_gate/ tests/` | Exit `0`. |
| `quality-gate --staged --prove ...` | Writes a passing `QualityProofAttestation`. |
## 10. Status implemented vs planned
| Status | Components |
|---|---|
| Live today | `pipeline`, `guardrails`, `access_control`, `audit`, `governance`, `rag_guardrails`, `maturity`, `standards_validator`, `cli`, `ai_governance.soc2_hipaa`. |
| Planned (not yet built) | Docker sandbox worker (`agent_worker.py`), OS/tool broker (`broker.py`), egress proxy (`proxy.py`), `guardrail_addon.py`, MCP Broker Mode. |
## 11. Interview Q and A
| Question | Answer |
|---|---|
| How is pre-commit fast enough? | Diff-hunk scoping + skip big/vendored files + parallel execution. |
| How do you stop an agent weakening its own guardrails? | Fail-closed defaults, strict allowlists, policy pinned by hash, and patches validated before write. |
| What's CBAC? | Capability-Based Access Control — read-only tools during tainted/untrusted phases. |
| How is a human approval protected? | HMAC signature + single-use nonce + TTL + args-hash pinning + no self-approval. |
| What's the split with the RAG repo? | `quality-gate` is the shared policy/contract layer; the RAG repo imports and enforces it. |
## 12. Key numbers
Exit codes `0/1/2` · SARIF 2.1.0 output · **159 tests pass** · policy pinned by SHA-256 `policy_hash`.
## 13. Guardrail improvement backlog
Additive proposals mapped to current modules (source untouched; not yet implemented):
| Area | Current State | Proposed Improvement | Reference |
|---|---|---|---|
| Supply-chain CVE ranges | `DependencySupplyChainScanner` (`quality_gate/guardrails.py`) flags `orjson`, `zotero-mcp-server`, `genai-toolbox`, `langgraph-api`, `langgraph` | Add `fastmcp<=4.2.7` (`CVE-2026-156830`), `mcp-python-interpreter` `1.2.4–1.2.5` (`CVE-2026-155815`), `cli-mcp-server<=0.2.5` (`CVE-2026-155816`/`25871`), `langgraph-checkpoint-postgres<3.1.3` (`CVE-2026-115883`), `mcp-atlassian<0.24.9` (`CVE-2026-152979`/`152952`/`145476`) | NVD/CVE Dec 2026 advisories |
| Skill manifest scanning | `PolicyBundle` pins `blocked_packages` and `high_risk_prefixes`; `SkillManifestScanner` (`quality_gate/skill_scanner.py`) scans `SKILL.md` / agent skill manifests for auto-exec setup scripts, unknown registries, and EtherHiding smart-contract C2 patterns; integrated into `QualityControlPipeline` | §D-6; JFrog `skills.sh` campaign (Dec 2026) |
| Formal action contracts | `RuntimeToolPEP.pre_tool_call()` runs deterministic regex/path/URL/CBAC checks | Explore declarative precondition/invariant hooks (neural-symbolic `ePCA`-style gates) for high-impact tool calls before execution | alphaXiv `ePCA` (Dec 2026) |
| Distributed HITL nonces and agent expiry | `ApprovalToken` uses HMAC-SHA256 + in-process `consumed_nonces` set; `AgentIdentity` has no `expires_at` (`quality_gate/access_control.py`) | Add pluggable shared nonce-store protocol (Redis/DB-backed) for multi-worker replay protection and optional `AgentIdentity.expires_at` / delegation chain | OWASP ASI03/ASI09 |
| Audit anchoring and CLI secret scrubbing | `AuditLogger` uses unkeyed SHA-256 JSONL hash chain (`quality_gate/audit.py`); `QualityProofAttestation` is unkeyed SHA-256 (`quality_gate/pipeline.py`) | Add optional HMAC/signing-key support for `AuditLogger` and `--prove` attestations, external SIEM/WORM anchor hook, and verbose-log stdin-token redaction (`CVE-2026-115885` class) | NIST SI RMF 2.0 / EN 18286:2026 |
| Agent/editor config protection (`AI-Hulud`) | `PolicyBundle.high_risk_prefixes` (`quality_gate/guardrails.py:543`) defaults to `("schema.sql", ".env", ".github/workflows/")` | Extend default `high_risk_prefixes` and pre-commit rules to flag mutations in `.claude/`, `.cursor/`, `.vscode/tasks.json`, `.vscode/settings.json`, `CLAUDE.md`, `AGENTS.md` | `AI-Hulud` campaign (Dec 2026) |
| Consumer CVE ranges and URL launcher check | `DependencySupplyChainScanner` omits `langchain-text-splitters`, `langgraph-cli`, and `open`; `validate_url()` does not inspect `$(...)` | Add `langchain-text-splitters<1.1.2` (`CVE-2026-41481`), `langgraph-cli` `0.4.15–0.4.32` (`CVE-2026-115885`), `open` `7.2.0–11.0.0` (`CVE-2026-119025`), and block `$(...)` in URLs passed to OS launchers | [NVD CVE-2026-41481](https://nvd.nist.gov/vuln/detail/CVE-2026-41481), [NVD CVE-2026-119025](https://nvd.nist.gov/vuln/detail/CVE-2026-119025) |
| MCP request-ID binding and metadata poisoning | `RuntimeToolPEP` validates HTTP transport headers and stdio config (`quality_gate/guardrails.py`); no tool-description scanner | Add session-scoped JSON-RPC request-ID correlation check (`CVE-2026-157949`) and `MCPTox`-style tool-metadata/docstring indirect-injection screening (`MCP-Guard` staged pipeline) | [CVE-2026-157949](https://www.cve.org/CVERecord?id=CVE-2026-157949), [arXiv:2508.14925](https://arxiv.org/abs/2508.14925), [arXiv:2508.10991](https://arxiv.org/abs/2508.10991) |
| Verifiable Policy-as-Code compilation | `PolicyBundle` is hand-authored JSON with `deny_by_default` (`quality_gate/guardrails.py:530`) | Evaluate generator-critic compilation of natural-language governance rules into verifiable Cedar policies for high-impact tool enforcement | [arXiv:2606.26649](https://arxiv.org/abs/2606.26649) |
| MCP proxy header spoofing and JSON-RPC parsing parity | `RuntimeToolPEP.validate_http_transport_headers()` (`quality_gate/guardrails.py:966`) validates `Origin`/`Sec-Fetch-Site`/`Host`/`Content-Type` and body size | Reject/strip untrusted MCP tool-routing headers (`X-Mesh-Mcp-Tool` class), enforce strict case-sensitive duplicate-key JSON-RPC parsing, and reject wildcard CORS on loopback transports | [NVD CVE-2026-158226](https://nvd.nist.gov/vuln/detail/CVE-2026-158226), [NVD CVE-2026-158227](https://nvd.nist.gov/vuln/detail/CVE-2026-158227), [NVD CVE-2026-157289](https://nvd.nist.gov/vuln/detail/CVE-2026-157289) |
| Additional MCP/LangChain CVE ranges | `DependencySupplyChainScanner._VULNERABLE_RANGES` (`quality_gate/guardrails.py:324`) covers `genai-toolbox`, `langgraph-api`, `langgraph` | Add `one-mcp<=1.0.13` (`CVE-2026-159135`), `mcp-memory-service<12.6.0` (`CVE-2026-157289`), `mongodb-mcp-server` `3.0.0–3.5.999` (`CVE-2026-159017`), and redact `default_envs_json`/`headers_json`/`args_json` from non-admin MCP registry outputs | [CVE-2026-159135](https://www.cve.org/CVERecord?id=CVE-2026-159135), [CVE-2026-159017](https://www.cve.org/CVERecord?id=CVE-2026-159017) |
| LLM `base_url` egress and MCP schema `$ref` validation | `RuntimeToolPEP.validate_model_selection()` (`quality_gate/guardrails.py:1170`) has no `base_url` allowlist; no JSON Schema `$ref` checker | Pin custom LLM `base_url` endpoints to allowlisted origins before forwarding auth headers (`CVE-2026-159204`) and reject external/`file://` `$ref` pointers in ingested MCP `inputSchema` definitions (`CVE-2026-144453`) | [CVE-2026-159204](https://www.cve.org/CVERecord?id=CVE-2026-159204), [CVE-2026-144453](https://www.cve.org/CVERecord?id=CVE-2026-144453) |
| HTTP redirect-hop literal-IP SSRF and `follow_redirects` audit | `RuntimeToolPEP.validate_url()` (`quality_gate/guardrails.py:769`) checks caller-supplied `redirect_chain` and obfuscated IP literals; no AST/static rule flags `follow_redirects=True` | Add a per-hop redirect validator helper rejecting loopback/RFC 1918/link-local literal IPs and a static check flagging unguarded `httpx`/`requests` `follow_redirects=True` (`CVE-2026-159632`) | [CVE-2026-159632](https://www.cve.org/CVERecord?id=CVE-2026-159632) |
| Fail-closed HTTP `Host`/`Origin` defaults and CSPRNG notification IDs | `RuntimeToolPEP.validate_http_transport_headers()` (`quality_gate/guardrails.py:986`) passes when `Origin` and `allowed_hosts` are omitted; no notification/session ID entropy checker | Add strict `require_origin_and_host=True` mode for HTTP `/mcp` transports (`CVE-2026-159434`) and a CSPRNG/non-sequential + principal-bound validator for transient notification IDs (`CVE-2026-157950`) | [NVD CVE-2026-159434](https://nvd.nist.gov/vuln/detail/CVE-2026-159434), [NVD CVE-2026-157950](https://nvd.nist.gov/vuln/detail/CVE-2026-157950) |
| Windows subprocess arg hardening and ontology PDP evaluation | `validate_mcp_stdio_command()` (`quality_gate/guardrails.py:890`) lacks Windows `cmd.exe` metacharacter checks (`%VAR%`, `^`); `_VULNERABLE_RANGES` omits `mcp-for-stata`; policy logic is procedural Python | Extend stdio/path validation with Windows `cmd.exe` metacharacter checks, add `mcp-for-stata<=1.22.0` (`CVE-2026-159269`), and evaluate decoupled ontology/declarative policy authorization (`AgenticRei`) | [CVE-2026-159269](https://www.cve.org/CVERecord?id=CVE-2026-159269), [arXiv:2612.04095](https://arxiv.org/abs/2612.04095) |
| OAuth callback error-param XSS and stored MCP HTML sanitization | `RuntimeToolPEP.validate_oauth_endpoints()` (`quality_gate/guardrails.py:1032`) checks URL origins only; `sanitize_output()` (`L1363`) strips invisible tags, secrets, and exfil links without HTML-escaping untrusted error/payload text | Add an HTML-escaping / callback-parameter safety helper for OAuth `error`/`error_description` views (`CVE-2026-160107`) and stored MCP content rendered in HTML sinks (`CVE-2026-159313`) | [NVD CVE-2026-160107](https://nvd.nist.gov/vuln/detail/CVE-2026-160107), [CVE-2026-159313](https://www.cve.org/CVERecord?id=CVE-2026-159313) |
| MCP implicit cross-object over-reach verification | `RolePolicy.evaluate()` (`quality_gate/access_control.py:90`) and `RuntimeToolPEP` authorize explicit tool names/roles pre-call with no post-call object-grant check | Add a post-call response authorization / DB-oracle hook verifying implicitly expanded or cross-referenced records stay within caller grants (`OverReach`) | [arXiv:2612.04826](https://arxiv.org/abs/2612.04826) |
| Formally verified reference monitors and meta-reasoning audits | `PolicyBundle` / `RuntimeToolPEP` enforce procedural Python and JSON policy checks | Evaluate Lean-verified SOP harness guards compiled via differential testing (`TAP`) and training-free meta-reasoning condition audits (`MetaGrail`) for high-impact tool chains | [arXiv:2612.19882](https://arxiv.org/abs/2612.19882), [arXiv:2612.28644](https://arxiv.org/abs/2612.28644) |
| Normalize-before-authorize key/path checks | `RuntimeToolPEP.pre_tool_call()` (`quality_gate/guardrails.py:1384`) and `validate_mcp_stdio_command()` (`L982`) enforce prefix/command rules without a shared whitespace-canonicalization helper; `_VULNERABLE_RANGES` (`L344`) omits `emcp-tools`/`emcp-lite` | Canonicalize/strip leading and trailing whitespace and control chars strictly *before* protected-key/path authorization checks and add `emcp-tools<3.23.5` / `emcp-lite<1.0.20` (`CVE-2026-160407`) | [NVD CVE-2026-160407](https://nvd.nist.gov/vuln/detail/CVE-2026-160407) |
| FastMCP Dec 22 GHSA ranges, OAuth body preset, and root `$ref`/`title` check | `DependencySupplyChainScanner._VULNERABLE_RANGES` (`quality_gate/guardrails.py:344`) omits `fastmcp`/`fastmcp-slim`; `validate_http_transport_headers()` (`L1078`) has a generic 1 MiB body cap with no OAuth-route preset or schema `$ref`/`title` checker | Flag `fastmcp`/`fastmcp-slim` `<3.4.17` / `<4.2.11` (`GHSA-6hqr-xhrp-282v`, `GHSA-c2xp-w798-5c6j`, `GHSA-qj57-rjw3-rgx3`, `GHSA-rr78-9cpj-xghq`, plus `<=4.2.7` for `CVE-2026-156830`), add an OAuth-route body-cap preset, and check root JSON-Schema `$ref`/`title` confusion | [PrefectHQ/fastmcp advisories](https://github.com/PrefectHQ/fastmcp/security/advisories) |
| JIT delegated authority and introspective serving hooks | `AgentIdentity` and `RolePolicy` (`quality_gate/access_control.py:31, 54`) authorize standing roles and static `max_impact_tier` | Add an optional per-task delegated-scope constraint + verified JIT policy hook separating standing bearer auth from task authorization (`AgentGuard`); track `SafeServe`-style attention/prefix-rollback hooks for self-hosted serving tiers | [arXiv:2612.36688](https://arxiv.org/abs/2612.36688), [arXiv:2612.25579](https://arxiv.org/abs/2612.25579) |
| Dec 27–28 MCP CVE ranges, hook identifier check, and destructive-dir confinement | `DependencySupplyChainScanner._VULNERABLE_RANGES` (`quality_gate/guardrails.py:344`) omits these packages; `validate_mcp_stdio_command()` (`L1069`) checks commands/args but not server-name identifiers or destructive `install_dir`/`rmtree` git-root bounds | Add `voicemode<9.2.0` (`CVE-2026-160699`), `polterguy-mcp<1.0.1` (`CVE-2026-160676`), `drawio-mcp-server<2.6.0` (`CVE-2026-160652`), `ecc-universal` `1.10.0–2.2.1` (`CVE-2026-160584`); validate MCP server names as strict identifiers before hook interpolation; reject destructive `install_dir` targets outside workspace root or enclosing git repos | [NVD CVE-2026-160699](https://nvd.nist.gov/vuln/detail/CVE-2026-160699), [CVE-2026-160676](https://www.cve.org/CVERecord?id=CVE-2026-160676), [NVD CVE-2026-160652](https://nvd.nist.gov/vuln/detail/CVE-2026-160652), [CVE-2026-160584](https://www.cve.org/CVERecord?id=CVE-2026-160584) |
| WebSocket `Host`/`Origin` CSWSH parity | `RuntimeToolPEP.validate_http_transport_headers()` (`quality_gate/guardrails.py:1165`) validates HTTP transport headers only | Extend header validation helper to cover WebSocket upgrade requests (`ws://`/`wss://`) so CSWSH/DNS-rebinding (`CVE-2026-160652`) cannot bypass HTTP `/mcp` checks | [NVD CVE-2026-160652](https://nvd.nist.gov/vuln/detail/CVE-2026-160652) |
| Per-tool definition-digest pinning (stale authority) | `ApprovalToken` and `RolePolicy.verify_approval()` (`quality_gate/access_control.py:42, 222`) bind `args_sha256` and `principal_id` without a tool-definition digest | Add optional `tool_definition_sha256` binding to `ApprovalToken` / `verify_approval()` so silent MCP schema or description widening invalidates prior approvals | [arXiv:2612.25397](https://arxiv.org/abs/2612.25397) |
| Recovery-aware persistence audit and multi-agent taint propagation | `AuditLogger` (`quality_gate/audit.py:80`) chains emitted events; `RuntimeToolPEP.pre_tool_call()` (`quality_gate/guardrails.py:1471`) tracks per-call `tainted` boolean | Add post-rollback persistence verification hooks scanning for latent scheduled jobs/outbox/external writes (`arXiv:2612.31782`) and `MASIF`-style global taint labels / opaque variable references across multi-agent handoffs (`arXiv:2612.37946`) | [arXiv:2612.31782](https://arxiv.org/abs/2612.31782), [arXiv:2612.37946](https://arxiv.org/abs/2612.37946) |

## 14. Downstream consumption doctrine

Codified Dec 2026 after the companion app (`enterprise-rag-pgvector-rbac`) shipped a **vendored copy** of this package that had silently drifted: 15 divergent files, fork-only features, upstream modules missing locally (fail-open behavior in the consuming UI), floating `@main` pins, and hook revs lagging runtime. Remediation ran in three phases — *measure drift → absorb the forks back here (v0.2.0 / v0.2.1) → delete the vendored tree* — producing rules every consumer (and our own release process) must follow:

1. **Immutable refs only.** Install from full 40-hex commit SHAs:
   ```bash
   pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@<40-hex-sha>"
   ```
   Never from moving branch names. Since v0.2.1 the supply-chain scanner blocks them as blocking `DEP-SEC-001` findings across `requirements*.txt`, `pyproject.toml`, and `uv.lock`.
2. **Atomic multi-surface bumps.** One version move touches every ref surface in a single commit — on the consumer side: both requirements files, the `.pre-commit-config.yaml` rev, and CI reusable-workflow `uses:` refs. Split-brain enforcement (hooks running older policy than runtime) was the original incident.
3. **Machine-checked consistency.** Consumers pair the pins with hygiene tests asserting four-surface equality, no floating refs, and shadow-free imports; partial bumps fail in seconds, not weeks.
4. **Detection loop, human application.** A scheduled job compares the pin against `main` and files a tracking issue; a human reviews the delta verdict (guardrail-scope changes deserve scrutiny), applies the atomic bump, and gates on a green suite. Encoded gotcha: for `compare/<pin>...HEAD`, staleness is `ahead_by` — reading `behind_by` makes the loop a silent no-op (it happened once, caught by live-fire logs).
5. **Release hygiene (this repo).** Tag functional releases (`git tag -a vX.Y.Z`); push with `--follow-tags` so annotated tags are never orphaned (v0.2.0 existed locally-only while docs advertised it); bump the `pyproject.toml` version in the release commit so consumers can distinguish installs by version string (chore-sync bumps within a release are indistinguishable by version — only the resolved SHA proves identity); keep `CHANGELOG.md` current.
6. **Absorb, don't fork.** Features born downstream get ported back with tests (v0.2.0 absorbed the SOC-2/HIPAA control validators, the HITL token-budget fail-open fix, and the signature-aware rule dispatch). This package must remain a strict superset so consumers can safely delete local copies.
7. **Reference implementation.** The companion repo carries the working consumer-side kit: weekly staleness workflow, single-source sentinel script, and dependency-hygiene test suite — copy the pattern, not the drift.
