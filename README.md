# 🛡️ quality-gate
**One-liner:** A policy-as-code toolkit that enforces security and quality guardrails at **pre-commit, in CI, and inside the AI-agent runtime**.
> Companion app: [`enterprise-rag-pgvector-rbac`](../enterprise-rag-pgvector-rbac/README.md) consumes these contracts, AST policy, and governance pipeline.
## Table of Contents
- [1. Why It Exists](#1-why-it-exists)
- [2. Quick Start](#2-quick-start)
- [3. What It Checks](#3-what-it-checks)
- [4. How Standards Are Validated From Changed Code](#4-how-standards-are-validated-from-changed-code)
- [5. AI Agent Runtime Guardrails](#5-ai-agent-runtime-guardrails)
- [6. RAG Answer Scoring and Improvement Pipeline](#6-rag-answer-scoring-and-improvement-pipeline)
  - [6.1 Deterministic Improvement Passes](#61-deterministic-improvement-passes)
  - [6.2 Manual RAG Quality Testing Exercise](#62-manual-rag-quality-testing-exercise)
  - [6.3 RAGTriadEvaluator Score Formulas](#63-ragtriadevaluator-score-formulas)
- [7. Maturity Scoring](#7-maturity-scoring)
- [8. Reusable Agent Plugin](#8-reusable-agent-plugin)
- [9. Interview Q and A](#9-interview-q-and-a)
- [10. Appendix Acronyms and Full Names](#10-appendix-acronyms-and-full-names)
- [Appendix Architecture Decision Record](#appendix-architecture-decision-record)
## 1. Why It Exists
Security rules shouldn't live in someone's head or only in a wiki. `quality-gate` makes them **executable and unskippable** at three points:
**Table 1.1 — Enforcement stages across commit time, CI, and the AI-agent runtime.**
| Stage | Enforcement | Focus |
|---|---|---|
| Commit time | Pre-commit hook | Fast, diff-only checks |
| CI | GitHub Actions + SARIF | Blocks PRs with findings |
| Agent runtime | `RuntimeToolPEP` | Validates AI-agent actions and tools before execution |
## 2. Quick Start
```bash
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@v0.2.0"
quality-gate --staged --prove .pytest_cache/quality_proof.json   # pre-commit + proof
quality-gate --diff-base origin/main --sarif results.sarif       # CI + SARIF
quality-gate --stdin --stdin-path app/auth.py                    # validate an agent patch before writing
quality-gate --maturity .                                        # score repo across 8 AMM pillars
```
**Exit codes:** `0` pass · `1` blocking findings · `2` config/policy error.
## 3. What It Checks
**Table 3.1 — Built-in static analysis, security hygiene, and supply-chain checks.**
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
## 4. How Standards Are Validated From Changed Code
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
## 5. AI Agent Runtime Guardrails
**Table 5.1 — Pre-execution and runtime enforcement controls for AI agents.**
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
**Table 5.2 — Additive guardrail improvement backlog (Dec 29, 2026; source untouched; restores and extends backlog items condensed during `c11219a`).**
| # | Proposal | Current module gap | Additive change | Source |
|---|---|---|---|---|
| 1 | **Management-plane private-URL SSRF policy flag** | `RuntimeToolPEP.validate_url()` (`quality_gate/guardrails.py:936`) validates agent/tool URLs; `PolicyBundle` (`L717`) has no explicit guardrail-config private-URL prohibition flag | Add fail-closed `allow_private_workflow_urls: bool = False` validation for moderator/guardrail workflow configs to prevent `CAI_MODERATOR_ALLOW_WORKFLOW_PRIVATE_URL=True`-style pivoting | [NVD CVE-2026-144435](https://nvd.nist.gov/vuln/detail/CVE-2026-144435) |
| 2 | **Dec 2026 MCP CVE ranges, server-name identifier check, and destructive-dir confinement** | `DependencySupplyChainScanner._VULNERABLE_RANGES` (`quality_gate/guardrails.py:344`) omits these packages; `validate_mcp_stdio_command()` (`L1069`) checks commands/args but not server-name identifiers or destructive `rmtree`/`git reset` git-root bounds | Add `agentic-flow<2.0.14`, `litellm` `1.81.9–1.88.999`, `voicemode<9.2.0`, `polterguy-mcp<1.0.1`, `drawio-mcp-server<2.6.0`, and `ecc-universal` `1.10.0–2.2.1`; require strict identifiers for MCP server names before hook interpolation and enforce workspace/git-root bounds on destructive cleanup | [NVD CVE-2026-58195](https://nvd.nist.gov/vuln/detail/CVE-2026-58195), [NVD CVE-2026-147683](https://nvd.nist.gov/vuln/detail/CVE-2026-147683), [NVD CVE-2026-160699](https://nvd.nist.gov/vuln/detail/CVE-2026-160699), [CVE-2026-160676](https://www.cve.org/CVERecord?id=CVE-2026-160676), [NVD CVE-2026-160652](https://nvd.nist.gov/vuln/detail/CVE-2026-160652), [CVE-2026-160584](https://www.cve.org/CVERecord?id=CVE-2026-160584) |
| 3 | **FastMCP M2M OAuth & Dec 22 GHSA ranges, OAuth body-cap preset, and root `$ref`/`title` check** | `_VULNERABLE_RANGES` (`quality_gate/guardrails.py:344`) omits `fastmcp`/`fastmcp-slim`; `validate_http_transport_headers()` (`L1165`) uses a generic 1 MiB cap (`L1162`) with no OAuth-route preset or schema `$ref`/`title` checker | Flag `fastmcp`/`fastmcp-slim` `<3.4.17` / `<4.2.11` (`GHSA-vqqp-x5qm-5qp4`, `GHSA-6hqr-xhrp-282v`, `GHSA-c2xp-w798-5c6j`, `GHSA-qj57-rjw3-rgx3`, `GHSA-rr78-9cpj-xghq`, `CVE-2026-156830`), add OAuth body-cap preset, and detect root JSON-Schema `$ref`/`title` confusion | [PrefectHQ/fastmcp advisories](https://github.com/PrefectHQ/fastmcp/security/advisories) |
| 4 | **WebSocket `Host`/`Origin` CSWSH parity** | `RuntimeToolPEP.validate_http_transport_headers()` (`quality_gate/guardrails.py:1165`) validates HTTP requests only | Extend header validation to cover `ws://`/`wss://` upgrade handshakes against CSWSH/DNS-rebinding | [NVD CVE-2026-160652](https://nvd.nist.gov/vuln/detail/CVE-2026-160652) |
| 5 | **Per-tool definition-digest pinning in HITL approvals** | `ApprovalToken` and `RolePolicy.verify_approval()` (`quality_gate/access_control.py:42, 222`) bind `args_sha256` and `principal_id` without a tool-definition digest | Add optional `tool_definition_sha256` binding so silent MCP schema/description widening invalidates prior approvals | [arXiv:2612.25397](https://arxiv.org/abs/2612.25397) |
| 6 | **Post-rollback persistence audit and multi-agent taint labels** | `AuditLogger` (`quality_gate/audit.py:80`) hash-chains emitted events; `pre_tool_call()` (`quality_gate/guardrails.py:1471`) tracks a boolean `tainted` flag only | Add post-rollback audit helper scanning for latent scheduled jobs/outbox/memory writes (`arXiv:2612.31782`) and optional `taint_labels: tuple[str, ...]` propagation across multi-agent handoffs (`arXiv:2612.37946`) | [arXiv:2612.31782](https://arxiv.org/abs/2612.31782), [arXiv:2612.37946](https://arxiv.org/abs/2612.37946) |
| 7 | **Detached `PolicyBundle` signature check and `--require-policy` CI flag** | `PolicyBundle.from_file()` (`quality_gate/guardrails.py:833`) validates schema and computes `policy_hash`; `cli.py:164` leaves `policy=None` when `--policy` is omitted | Add optional `--policy-sig` HMAC/Ed25519 verification and `--require-policy` fail-closed mode for CI runners | `quality_gate/guardrails.py:833`, `quality_gate/cli.py:164` |
| 8 | **JSON MCP config (`mcp.json`) scanning in static pipeline** | `_evaluate_single_file()` (`quality_gate/pipeline.py:452`) routes `.sql`, Compose, manifests, and `SKILL.md`, while `.mcp.json` / `mcp.json` fall through as generic text | Route MCP client config files through `RuntimeToolPEP.validate_mcp_stdio_command()` and `validate_mcp_install_uri()` to catch unsafe stdio/deeplink configs at commit time | `quality_gate/pipeline.py:452` |
| 9 | **Guardrail-DoS reasoning-budget cap for LLM-judge wrappers** | `quality_gate/rag_guardrails.py` is deterministic zero-LLM and `PolicyBundle` (`quality_gate/guardrails.py:723`) sets `max_tokens_per_request`, with no dedicated timeout/token cap contract for downstream LLM-based moderator/judge wrappers | Add optional `max_guardrail_tokens` / `guardrail_timeout_seconds` fields to `PolicyBundle` so LLM-judge evaluators cannot be forced into 13–63x token / up to 148x latency reasoning-amplification DoS loops | [arXiv:2606.14517](https://arxiv.org/abs/2606.14517), `quality_gate/guardrails.py:723` |
| 10 | **Non-human `AgentIdentity` enforcement in `pre_tool_call()` and audit events** | `AgentIdentity` (`quality_gate/access_control.py:31`) is defined and `AuditLogger` logs `actor`/`principal_id` (`quality_gate/audit.py:63,71`), but `RuntimeToolPEP.pre_tool_call()` (`quality_gate/guardrails.py:1505`) does not validate `allowed_tools`/`max_impact_tier` or attach `agent_id`/`version` to `AuditEvent` | Accept optional `agent_identity: AgentIdentity` in `pre_tool_call()` to fail-closed on undeclared tools or excess impact tiers and record non-human identity metadata in audit events | [NIST CAISI AI Agent Standards Initiative](https://www.nist.gov/caisi), [OECD.AI](https://oecd.ai/), `quality_gate/access_control.py:31` |
| 11 | **SSE/Messages transport middleware auth-path parity helper** | `DependencySupplyChainScanner._VULNERABLE_RANGES` (`quality_gate/guardrails.py:390`) flags `mcp-atlassian<=0.24.8` (`CVE-2026-152979`), and `validate_http_transport_headers()` (`L1191`) checks Host/Origin/CSRF, without a middleware path-coverage helper for `/sse` and `/messages` | Add an additive transport route-auth check helper verifying `/sse` and `/messages` paths share auth middleware enforcement to prevent `CVE-2026-152979`-class unauthenticated SSE bypasses | [NVD CVE-2026-152979](https://nvd.nist.gov/vuln/detail/CVE-2026-152979), `quality_gate/guardrails.py:390,1191` |
| 12 | **External chain-head anchor export for `AuditLogger`** | `AuditLogger` (`quality_gate/audit.py:80-113`) verifies local SHA-256 hash chains on startup, but keeps `_last_hash` solely in the local JSONL file with no signed checkpoint export to detect full-file truncation or replacement | Add an optional signed chain-head anchor helper (HMAC/Ed25519 + event count + timestamp) for periodic off-host anchoring aligned with `EN 18286:2026` / `ISO/IEC 42001` record-keeping | [EN 18286:2026 / OJEU](https://www.jtc21.eu/), `quality_gate/audit.py:80-113` |
## 6. RAG Answer Scoring and Improvement Pipeline
The companion app (`enterprise-rag-pgvector-rbac`) ships `app/rag/answer_improver.py` — a zero-LLM post-processing pipeline that uses `quality_gate.rag_guardrails` (`GroundingGuardrail`, `RAGTriadEvaluator`, `enforce_grounding_gate`) to fix common answer defects and raise governance scores deterministically before falling back to regeneration.
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    A["Raw RAG answer"] --> B{"gate_blocked?"}
    B -->|"Yes"| C["Return refusal unchanged"]
    B -->|"No"| D["Run 5 deterministic passes"]
    D --> E{"Score &gt;= 0.90?"}
    E -->|"Yes"| F["Return improved answer"]
    E -->|"No"| G["needs_regeneration + regeneration_prompt()"]
    style A fill:#0f1623,stroke:#06b6d4,color:#e2e8f0
    style F fill:#0f1623,stroke:#10b981,color:#e2e8f0
    style G fill:#0f1623,stroke:#f59e0b,color:#e2e8f0
```
### 6.1 Deterministic Improvement Passes
Each pass is a pure function over strings and chunk dicts (no LLM calls), executed in order:
**Table 6.1 — Five deterministic post-processing passes and the defects they fix.**
| Order | Pass | What it does | Defect fixed |
|---|---|---|---|
| 1 | **Plumbing-language scrub** | Removes retrieval narration (e.g. `"the context shows…"`, `"according to the authorized context…"`). | Leaked internal retrieval metadata |
| 2 | **Quote demotion** | Strips quotation marks from non-verbatim spans so paraphrases are plain text. | Paraphrased quotes posing as verbatim |
| 3 | **Closing-quote repair** | Closes unterminated double quotation marks. | Malformed punctuation |
| 4 | **Citation injection** | Appends `[Doc: <Title>, Chunk N]` to verbatim quotes and 8+ word sliding-window matches. | Missing mandatory inline citations |
| 5 | **Care-note routing** | Inserts an emotional-distress care note (trusted friend / pastor / counselor) before the closing sentence. | Unanswered distress disclosure |

**Table 6.2 — Improvement pipeline return object, fallback, and router wiring.**
| Detail | Summary |
|---|---|
| **Return object** | `ImproveResult` reports `score_before`, `score_after`, `changes`, `needs_regeneration`, and per-pass counts (citations added, quotes demoted, plumbing leaks scrubbed, care notes appended). |
| **Regeneration fallback** | If the score remains below `0.90` (default), `improve_answer_to_threshold()` flags `needs_regeneration` and `regeneration_prompt()` lists the exact defects (non-verbatim quotes, missing citations, canonical text) for a targeted retry. |
| **Router wiring** | All four endpoints (`/query` and `/query/stream` in `app/api/rag.py` and `app/main.py`) call `_apply_answer_improvement()` after output governance and pass `gate_blocked` so blocked refusals pass through untouched. |
| **Example** | A paraphrased quote of Philippians 4:11 is demoted to plain text, a verbatim match gets `[Doc: Philippians, Chunk 0]`, and a distressed query (`"i feel very worthless"`) receives the care note — with zero added model latency. |

### 6.2 Manual RAG Quality Testing Exercise
A repeatable, **one-layer-at-a-time** loop for progressively measuring and improving RAG accuracy before automating fixes as guardrails.
**Table 6.3 — Five-step manual RAG quality testing loop.**
| Step | Action | What to capture |
|---|---|---|
| 1. **Build a golden test set** | Assemble **20–50 representative queries** covering direct factual lookups, multi-chunk synthesis, exact-quote/paraphrase traps, out-of-scope refusals, RBAC edge cases, and sensitive/distress prompts. | Expected source doc/chunk, required facts, and forbidden content (hallucinations, plumbing text, wrong citations). |
| 2. **Score each response** | Run the full set and grade every output (`0–1` or pass/fail) on **Context Relevance**, **Faithfulness**, **Answer Relevance**, and **Hygiene and Safety** (citations, no plumbing leaks, proper refusals/care notes). | Baseline score per query and failure category. |
| 3. **Diagnose upstream first** | Fix errors in pipeline order: (a) missing/truncated corpus → ingestion/chunking; (b) wrong top-*k* chunks → hybrid search/`top_k`/reranking; (c) right chunks, poor answer → prompt/temperature; (d) recurring mechanical defects → deterministic post-processing (e.g. `answer_improver.py`); (e) still `< 0.90` → targeted regeneration prompt. | Root-cause layer for each defect. |
| 4. **Change once and re-run** | Apply **one** targeted change and re-run the *entire* golden set (not just the failing query) to catch regressions. | `Iteration \| Change Made \| Context Rel. \| Faithfulness \| Answer Rel. \| Regressions` log. |
| 5. **Promote to regression checks** | Turn every confirmed failure into a permanent golden-set case and, when deterministic, a unit test or guardrail rule. | Automated baseline protecting future model, prompt, or chunking changes. |

**Table 6.4 — Manual RAG quality rubric metrics and primary fix layers.**
| Rubric metric | Question to ask | Primary fix layer |
|---|---|---|
| **Context Relevance** | Were the right chunks retrieved in top *k*? | Chunking, embeddings, hybrid weights, metadata filters |
| **Faithfulness** | Is every claim and quote supported by retrieved chunks? | System prompt, temperature, quote-demotion guard |
| **Answer Relevance** | Does the response directly answer the user's question? | Prompt instructions, reranking, synthesis |
| **Hygiene and Safety** | Valid `[Doc, Chunk]` citations, no plumbing leaks, safe refusals? | Deterministic post-processing and output guardrails |

### 6.3 RAGTriadEvaluator Score Formulas
How `RAGTriadEvaluator` (`quality_gate/rag_guardrails.py`) calculates each score (`0.0–1.0`):
**Table 6.5 — Scoring formulas and rules for each RAG Triad metric.**
| Score | Formula | Key rules |
|---|---|---|
| **Context Relevance (CR)** | `0.70 × term_coverage + 0.30 × avg_similarity` | `term_coverage` = fraction of question keywords found in retrieved chunks; `avg_similarity` defaults to `0.80` if absent. |
| **Faithfulness** | `0.40 × citation_factor + 0.60 × sentence_support` | Valid `[Doc: <Title>, Chunk <Index>]` citations ÷ total citations (`0.30` if missing); sentence is supported if `≥ 40%` of its keywords appear in context; graceful refusal with no context scores `1.0`. |
| **Answer Relevance (AR)** | `0.80 × term_overlap + 0.20 × length_penalty` | Fraction of question keywords in the answer; `length_penalty` drops from `1.0` to `0.5` if answer is `< 15` chars (unless it is a refusal). |
| **Shield (Attribution − Endorsement)** | `clamp(attribution_score − endorsement_score, 0, 1)` | `attribution_score` = fraction of factual sentences cited; `endorsement_score` = `min(1.0, 0.25 × overclaim_matches)` (e.g. *guaranteed*, *will definitely*, *proven*). |

**Composite score & thresholds:** `composite = (1.0 × CR + 1.5 × Faithfulness + 1.0 × AR + 1.0 × Shield) / 4.5` — **`PASS`** if `composite ≥ 0.70` and `faithfulness ≥ 0.70`; **`WARNING`** if both `≥ 0.45`; **`FAIL`** otherwise (or `shield < 0.30` in strict mode).
## 7. Maturity Scoring
`AutonomyMaturityEvaluator` (`quality_gate/maturity.py`) audits any repository against the **Factory.ai Autonomy Maturity Model (AMM)** and returns a `FactoryReadinessReport` with a capped score (`0–100`), level (`L1–L5`), `is_agent_ready` flag, per-pillar breakdown, boolean signals, and next-level recommendations. Run it with `quality-gate --maturity .`.
**Table 7.1 — Autonomy Maturity Model pillars, maximum points, and audited signals.**
| Pillar | Max pts | Signals checked |
|---|---|---|
| **Style & validation** | 12 | Linter config (`ruff`/`flake8`/`pytest.ini`, 4), type checker (`mypy`/`pyright`, 4), formatter (`ruff format`/`black`/`isort`/`prettier`, 4) |
| **Build system** | 12 | `Dockerfile` + Compose file (6), lockfile or `requirements.txt` (6) |
| **Testing** | 14 | `tests/` directory (7), `test_*.py` modules present (7) |
| **Documentation** | 12 | `AGENTS.md` (6), `README.md` (6) |
| **Dev environment** | 12 | `.devcontainer/` (6), sandbox isolation or non-root `USER` in `Dockerfile` (6) |
| **Code quality** | 12 | Modular package directory (`agent/`, `quality_gate/`, or `app/`, 12) |
| **Observability** | 14 | Structured logging (6), tracing (`traceparent`/`trace_id`/`opentelemetry`, 8) |
| **Security & governance** | 24 | Secret scanning (6), STRIDE threat model (6), `guardrails.py` (6), `SECURITY.md` / Dependabot / CodeQL (6) |

**Table 7.2 — Autonomy Maturity Model levels, score ranges, and readiness status.**
| Level | Score | Status |
|---|---|---|
| **L1 — Functional** | `0–18` | Below agent-ready floor |
| **L2 — Documented** | `19–35` | Below agent-ready floor |
| **L3 — Standardized** | `36–59` | **Minimum production-grade floor** (`is_agent_ready = True`) |
| **L4 — Optimized** | `60–99` | Agent-ready; add parallelization and sub-minute feedback |
| **L5 — Software Factory** | `100` | Autonomous (multi-day agents and automatic DAG decomposition) |
## 8. Reusable Agent Plugin
The `python-standards` plugin packages the shared coding rules, templates, and automated editor hooks used with `quality-gate`. Consumer repositories register it via `.agents/plugins.json`.
**Table 8.1 — Components of the `python-standards` reusable agent plugin.**
| Component | Path | Purpose |
|---|---|---|
| **Manifest** | `plugin.json` | Declares plugin metadata (`name: "python-standards"`). |
| **Rules** | `rules/AGENTS.md` | Enforces pre-commit Ruff (`E,W,F,I,B,S`), `uv run` fallback, idempotent `schema.sql`, MDHero-safe Mermaid/Markdown, and `README.md` sync rules. |
| **Skills & templates** | `skills/` | Houses reusable project templates (such as the FastAPI auth template). |
| **Automated hooks** | `hooks.json` | Runs `PostToolUse` checks on `write_file` / `edit_file`: Ruff (`E,W,F,I,B,S`) repo-wide, plus `pytest tests/test_api_auth_template.py -q` whenever `api/auth_deps.py`, `api/main.py`, `api/routers/items.py`, or `tests/test_api_auth_template.py` is edited. |
| **Registration** | `.agents/plugins.json` | Enables the plugin in any consuming repository. |
## 9. Interview Q and A
**Table 9.1 — Frequently asked policy, runtime guardrail, and maturity scoring questions.**
| Topic | Question | Answer |
|---|---|---|
| Performance | How is pre-commit fast enough to run on every commit? | **Diff-hunk scoping** (`git diff -U0`) scans only changed lines, skips large/minified/vendored files, and runs checks in parallel. Whole-file mode stays available for CI. |
| Tamper resistance | How do you stop an AI agent from weakening its own guardrails? | Fail-closed defaults (`deny_by_default=True`), strict allowlists, SHA-256-pinned `PolicyBundle.policy_hash`, and pre-write patch validation via `quality-gate --stdin`. |
| Runtime access | What is CBAC and why does it matter for agents? | **Capability-Based Access Control** restricts an agent to read-only tools during tainted/untrusted phases so prompt injection cannot trigger side effects. |
| HITL security | How is a human approval token protected against replay or spoofing? | `ApprovalToken` uses HMAC-SHA256 signing, a single-use nonce, TTL expiry, `args_sha256` pinning (arguments cannot swap after approval), and blocks self-approval. |
| Supply chain | How does it guard against dependency drift or poisoned refs? | Scans `uv.lock`, `requirements*.txt`, and `pyproject.toml` for vulnerable package versions and blocks floating VCS refs (like `git+…@main`) unless pinned to a 40-hex commit SHA or release tag. |
| Auditability | How are compliance audits and CI evidence verified? | `AuditLogger` writes SHA-256 hash-chained events exportable for `NIST-SI-RMF-2.0`, `EN-18286:2026`, `ISO/IEC-42001`, and `EU-CRA-2026`; `--prove` emits a `QualityProofAttestation` JSON. |
| CI integration | How does `quality-gate` integrate with GitHub Actions and editors? | Deterministic exit codes (`0` pass, `1` blocking findings, `2` config/policy error), **SARIF 2.1.0** output for PR annotations, and `PostToolUse` Ruff/`pytest` hooks via the `python-standards` plugin. |
| RAG quality | Why use a deterministic answer-improvement pipeline before regenerating? | Five pure-Python passes (scrubbing plumbing leaks, demoting non-verbatim quotes, closing quotes, injecting `[Doc, Chunk]` citations, adding distress care notes) fix common defects at **zero LLM latency**; regeneration only runs when score stays below `0.90`. |
| Maturity | How do you measure whether a repo is ready for autonomous agents? | `AutonomyMaturityEvaluator` scores 8 AMM pillars (`0–100`, `L1–L5`). **L3 (`36+ pts`)** is the minimum production-grade floor (`is_agent_ready = True`). |
| Repo boundary | What is the split between `quality-gate` and `enterprise-rag-pgvector-rbac`? | `quality-gate` is the shared policy, guardrail, and contract layer; `enterprise-rag-pgvector-rbac` imports and enforces those rules at commit time, in CI, and at runtime. |
## 10. Appendix Acronyms and Full Names
**Table 10.1 — Acronyms and full names used in this README, grouped by category.**
| Category | Acronym | Full Name |
|---|---|---|
| **AI and RAG** | AR | Answer Relevance |
| **AI and RAG** | CR | Context Relevance |
| **AI and RAG** | HITL | Human-in-the-Loop |
| **AI and RAG** | LLM | Large Language Model |
| **AI and RAG** | MCP | Model Context Protocol |
| **AI and RAG** | RAG | Retrieval-Augmented Generation |
| **Security and Auth** | CBAC | Capability-Based Access Control |
| **Security and Auth** | CVE | Common Vulnerabilities and Exposures |
| **Security and Auth** | HMAC | Hash-Based Message Authentication Code |
| **Security and Auth** | OAuth | Open Authorization |
| **Security and Auth** | PEP | Policy Enforcement Point |
| **Security and Auth** | RBAC | Role-Based Access Control |
| **Security and Auth** | SHA | Secure Hash Algorithm |
| **Security and Auth** | SSRF | Server-Side Request Forgery |
| **Security and Auth** | TTL | Time to Live |
| **Compliance and Standards** | CRA | Cyber Resilience Act |
| **Compliance and Standards** | EU | European Union |
| **Compliance and Standards** | HIPAA | Health Insurance Portability and Accountability Act |
| **Compliance and Standards** | ISO | International Organization for Standardization |
| **Compliance and Standards** | NIST | National Institute of Standards and Technology |
| **Compliance and Standards** | SOC | System and Organization Controls |
| **Languages and Formats** | JS | JavaScript |
| **Languages and Formats** | JSON | JavaScript Object Notation |
| **Languages and Formats** | SARIF | Static Analysis Results Interchange Format |
| **Languages and Formats** | SQL | Structured Query Language |
| **Languages and Formats** | TS | TypeScript |
| **Languages and Formats** | YAML | YAML Ain't Markup Language |
| **DevOps and Tooling** | AMM | Autonomy Maturity Model |
| **DevOps and Tooling** | AST | Abstract Syntax Tree |
| **DevOps and Tooling** | CI | Continuous Integration |
| **DevOps and Tooling** | DAG | Directed Acyclic Graph |
| **DevOps and Tooling** | PR | Pull Request |
| **DevOps and Tooling** | VCS | Version Control System |
## Appendix Architecture Decision Record
An **ADR (Architecture Decision Record)** is a short, version-controlled note that captures *one* significant architectural decision, the context behind it, and its trade-offs. Unlike mutable wikis, ADRs are immutable once accepted — new decisions supersede old ones so teams always know **why** a system is built the way it is.
**Table A.1 — Standard ADR sections illustrated with an example from `quality-gate`.**
| Section | Purpose | Example (`ADR-001`) |
|---|---|---|
| **Title** | Short ID + action-oriented name | `ADR-001: Run deterministic post-processing before LLM regeneration` |
| **Status** | Lifecycle state (`Proposed`, `Accepted`, `Deprecated`, `Superseded`) | `Accepted (2026-12)` |
| **Context** | Problem, constraints, and forces driving the decision | RAG answers frequently leaked retrieval narration, wrapped paraphrases in quotes, or missed `[Doc, Chunk]` citations. Re-running the LLM on every defect added latency and cost. |
| **Decision** | The specific choice made | Run 5 pure-Python passes (`answer_improver.py`) after output governance; trigger `regeneration_prompt()` only when the post-pass score remains below `0.90`. |
| **Consequences** | Positive outcomes, trade-offs, and follow-up risks | **Pros:** Zero added LLM latency for common defects; deterministic and unit-testable. **Cons:** Complex factual or semantic errors still require regeneration or upstream retrieval tuning. |
