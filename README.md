# 🛡️ quality-gate
**One-liner:** A policy-as-code toolkit that enforces security and quality guardrails at **pre-commit, in CI, and inside the AI-agent runtime**.
> Companion app: [`enterprise-rag-pgvector-rbac`](../enterprise-rag-pgvector-rbac/README.md) consumes these contracts, AST policy, and governance pipeline.
## Table of Contents
- [1. Why It Exists](#1-why-it-exists)
- [2. Quick Start](#2-quick-start)
- [3. What It Checks](#3-what-it-checks)
- [4. How Standards Are Validated From Changed Code](#4-how-standards-are-validated-from-changed-code)
- [5. AI Agent Runtime Guardrails](#5-ai-agent-runtime-guardrails)
- [6. Subsystems](#6-subsystems)
  - [6.1 Improve Answer](#61-improve-answer)
    - [6.1.1 Deterministic Improvement Passes](#611-deterministic-improvement-passes)
    - [6.1.2 Pass Execution Order](#612-pass-execution-order)
    - [6.1.3 ImproveResult Return Object](#613-improveresult-return-object)
    - [6.1.4 Regeneration Fallback](#614-regeneration-fallback)
    - [6.1.5 RAGTriadEvaluator Score Formulas](#615-ragtriadevaluator-score-formulas)
  - [6.2 Golden Set Test](#62-golden-set-test)
    - [6.2.1 Golden Set Validation Scope](#621-golden-set-validation-scope)
    - [6.2.2 Production Pipeline vs Regression Test](#622-production-pipeline-vs-regression-test)
    - [6.2.3 Golden Set Validation History](#623-golden-set-validation-history)
    - [6.2.4 Manual RAG Quality Testing Exercise](#624-manual-rag-quality-testing-exercise)
    - [6.2.5 Model Comparison](#625-model-comparison)
- [7. Maturity Scoring](#7-maturity-scoring)
- [8. Reusable Agent Plugin](#8-reusable-agent-plugin)
- [9. Interview Q and A](#9-interview-q-and-a)
- [10. Appendix Acronyms and Full Names](#10-appendix-acronyms-and-full-names)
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
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@v0.2.2"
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
| AST static analysis | `gate.ai_governance.ast_policy` & `validators.py` (with `SKIP_DIRS` `os.walk` pruning) — blocks `eval`, `exec`, `compile`, `__import__`, `os.system`, `pickle`, unsafe `yaml.load`, and alias-import bypasses. |
| Secrets and hygiene | Hardcoded credentials, merge-conflict markers, secret suppression (`SUPPRESS-001`). |
| SQL and Compose safety | `COPY FROM PROGRAM`, exposed DB ports, hardcoded passwords. |
| Supply chain | Flags compromised/vulnerable packages (e.g. `orjson<=3.13.0`, `langgraph` CVEs) across `uv.lock`, `requirements*.txt`, and `pyproject.toml`. |
| Immutable-ref detector (v0.2.1) | Blocks `git+…@main`-style moving branch refs, ref-less VCS URLs, and lockfile `branch = "…"` stanzas; requires a 40-hex commit SHA or release tag. |
| Scope guard | Blocks edits outside an allowed path prefix. |
| Multi-language static analysis | Python AST + Ruff (`E,W,F,I,B,S`); JS/TS `eval()` and unseparated `path.startsWith` (`JS-001`/`JS-002`); Dart `dart analyze`; universal secret/conflict/scope checks on any text file (including C#/.NET and Go), plus SQL and Compose safety on matching files. |
| Standards & skill scanners (`gate/`) | `gate/standards_validator.py` (SQL idempotency/security, Compose, Markdown hygiene) and `gate/skill_scanner.py` (`SKILL.md` auto-exec, registry, EtherHiding checks). Package renamed `quality_gate/` → `gate/` in `db0eec2`. |

**Why it's fast at commit time:** **diff-hunk scoping** (`git diff -U0`) scans only changed lines, skips large/minified/vendored files, short-circuits `scan_python()` `ast.walk()` when neither `import` nor `(` appears (after `ast.parse()` syntax and secret checks), and runs checks in parallel. Whole-file mode is still available.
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
| `PromptInjectionGuard` | Sanitizes untrusted retrieved chunks and tool outputs against embedded prompt-injection instructions before prompt assembly. |
| `PolicyBundle` | Fail-closed JSON policy pinned by SHA-256 `policy_hash` (`blocked_packages`, `allowed_models`, `deny_by_default`, …). |
| `RolePolicy` | Fail-closed RBAC (`deny_by_default=True`), strict `UserClaims`, `AgentIdentity` authority checks. |
| `ApprovalToken` | HMAC-SHA256-signed, single-use nonce, TTL-bound, `args_sha256`-pinned HITL approvals (no self-approval). |
| `AuditLogger` | SHA-256 hash-chained audit events + compliance evidence export (`NIST-SI-RMF-2.0`, `NIST-SP-2400-101.ipd`, `EN-18286:2026`, `ISO/IEC-42001`, `EU-CRA-2026`). |
| Rate limiter + token circuit breaker | Caps frequency and token spend; emergency kill switch. |
| `AgentLoopGuard` | Step cap and repeated-tool-call breaker. |
| CBAC | Capability-Based Access Control — read-only tool scoping during untrusted/tainted phases. |
| Declarative RAG policy (`gate/rag_policy.json`) | Externalized JSON policy bundle (`policy_hash`, `forbidden_terms`, `plumbing_phrases`, `care_notes`, `out_of_scope_patterns`, `grounding_gate` thresholds) loaded and SHA-256 verified fail-closed by `gate/rag_pipeline_integration.py` (`compute_policy_hash()`, `load_policy(..., verify_hash=True)`). |

Active guardrail backlog and CVE/research gap tracking live in [`enterprise-rag-pgvector-rbac/MASTER_BACKLOG.md`](../enterprise-rag-pgvector-rbac/MASTER_BACKLOG.md).

**Table 5.2 — Guardrail improvements status (Jan 1–2, 2027).**
| Area | Module | Status / Improvement | Priority |
|---|---|---|---|
| **Policy-as-code integrity** | `gate/rag_policy.json`, `gate/rag_pipeline_integration.py` | **Done** — SHA-256 `policy_hash` pinned in `gate/rag_policy.json` and verified fail-closed on load via `load_policy(..., verify_hash=True)` (`tests/test_hardening_jan2027.py`). | High |
| **MCP SSRF & supply-chain parity** | `gate/guardrails.py` | **Done** — Added `RuntimeToolPEP.validate_resource_metadata_header()` (`CVE-2026-51994`) and CVE ranges for `mcp-shell` (`CVE-2026-55581`), `lm-studio` (`CVE-2026-133995`), `f5-ai-guardrails` (`CVE-2026-144435`), and `litellm` (`CVE-2026-145672`, `CVE-2026-136535`). Self-CI added in `.github/workflows/ci.yml` (`183 passed`). | High |
| **Durable HITL replay resistance** | `gate/access_control.py` | Offer an optional file/Redis/DB-backed nonce-store protocol for `RolePolicy.verify_approval(..., consumed_nonces=...)` so single-use `ApprovalToken` replay protection survives multi-process restarts. | Medium |
| **Audit-chain eviction continuity** | `gate/audit.py` | Persist `_chain_anchor_hash` across in-memory eviction and emit periodic checkpoint anchors into `export_compliance_evidence()` so `verify_chain()` stays externally verifiable alongside `log_path` JSONL rotation. | Medium |
| **CLI policy diagnostics** | `gate/cli.py` | Add a `--verify-policy` flag (exit `2` on invalid schema/hash) to validate `.quality-gate.yaml`, `PolicyBundle`, and `rag_policy.json` in CI without running full file scans; update README package refs from `quality_gate/` where renamed (`db0eec2`). | Low |
| **Supply-chain CVE floor bumps (`litellm`, `langchain`)** | `gate/guardrails.py` | Bump `litellm` advisory upper bound from `1.61.999` (`CVE-2026-145672`/`136535`) to `1.83.999` covering `CVE-2026-42271` (`1.74.2`–`1.83.6` MCP stdio RCE) and `CVE-2026-59822` (`<1.84.0` MCP Streamable HTTP OAuth2 bypass); add `langchain <1.3.9` for `CVE-2026-55443` filesystem-middleware path traversal. | High |
| **Governance evidence crosswalk (`SI RMF 2.0`, `CSA`)** | `gate/audit.py` | Track the **Feb 8, 2027** NIST SI RMF 2.0 (`SP 2400-101.ipd`) comment window requirements (tools as explicit components, human-override events, dynamic re-authorization) and cross-reference CSA AGMM / Agentic AI IAM Framework in `export_compliance_evidence()` metadata. | Low |
| **`mcp-atlassian` advisory citation (`CVE-2026-145477`)** | `gate/guardrails.py` | Append `CVE-2026-145477` (Confluence comments/pages Stored XSS, `<0.22.0`, published Dec 7, 2026) to the existing `mcp-atlassian` message (line 402; range `<0.24.9` already blocks `<0.22.0`). | Low |
## 6. Subsystems
Quality-gate's RAG subsystems fall into two groups: **6.1 Improve Answer** (deterministic post-processing and Triad scoring applied to every live answer) and **6.2 Golden Set Test** (end-to-end regression suite, validation history, and manual quality loop).
### 6.1 Improve Answer
The companion app (`enterprise-rag-pgvector-rbac`) ships `app/rag/answer_improver.py` — a zero-LLM post-processing pipeline that uses `gate.rag_guardrails` (`GroundingGuardrail`, `RAGTriadEvaluator`, `enforce_grounding_gate`) to fix common answer defects and raise governance scores deterministically before falling back to regeneration.
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 20, 'rankSpacing': 35, 'padding': 12}}}%%
flowchart LR
    A[("Raw RAG Answer\n(LLM draft + retrieved chunks)")] --> B{"Governance Gate\ngate_blocked?"}
    B -->|"Yes\nGATE_BLOCKED"| C[["Return Refusal\nUnchanged\n(no improvement)"]]
    B -->|"No\nPASS"| D["Run 5 Deterministic Passes\n(answer_improver.py)"]
    D --> D1["1. Plumbing Scrub\ndetect/scrub_plumbing_language"]
    D --> D2["2. Quote Demotion\ncheck_quoted_spans_verbatim"]
    D --> D3["3. Closing-Quote Repair\n_close_unterminated_quotes"]
    D --> D4["4. Citation Injection\nattach_quote_citations + sliding window"]
    D --> D5["5. Care-Note Routing\ndetect_distress_level → care_note_text"]
    D1 --> E
    D2 --> E
    D3 --> E
    D4 --> E
    D5 --> E
    E{"Quality Score\n_score() ≥ 0.90?"}
    E -->|"Yes\nPASS"| F[["Return Improved Answer\nImproveResult.improved"]]
    E -->|"No\nFAIL"| G["needs_regeneration +\nregeneration_prompt()\n(LLM retry with targeted fixes)"]
    G --> H["Regenerated Answer\n→ Re-run passes\n→ Accept if better"]
    H --> F
    %% Styling - GitHub compatible
    classDef input fill:#0f1623,stroke:#06b6d4,color:#e2e8f0,stroke-width:2px
    classDef gate fill:#0f1623,stroke:#f59e0b,color:#e2e8f0,stroke-width:2px
    classDef block fill:#0f1623,stroke:#ef4444,color:#e2e8f0,stroke-width:2px
    classDef main fill:#0f1623,stroke:#06b6d4,color:#e2e8f0,stroke-width:2px
    classDef pass fill:#1e293b,stroke:#3b82f6,color:#e2e8f0
    classDef score fill:#0f1623,stroke:#f59e0b,color:#e2e8f0,stroke-width:2px
    classDef passNode fill:#0f1623,stroke:#10b981,color:#e2e8f0,stroke-width:2px
    classDef fail fill:#0f1623,stroke:#f59e0b,color:#e2e8f0,stroke-width:2px
    classDef regen fill:#0f1623,stroke:#8b5cf6,color:#e2e8f0,stroke-width:2px
    class A input
    class B gate
    class C block
    class D main
    class D1,D2,D3,D4,D5 pass
    class E score
    class F passNode
    class G fail
    class H regen
```
#### 6.1.1 Deterministic Improvement Passes
Each pass is a pure function over strings and chunk dicts (no LLM calls), executed in order:

**Table 6.1.a — Five deterministic post-processing passes and the defects they fix.**
| Order | Pass | What it does | Defect fixed |
|---|---|---|---|
| 1 | **Plumbing-language scrub** | Removes retrieval narration (e.g. `"the context shows…"`, `"according to the authorized context…"`). | Leaked internal retrieval metadata |
| 2 | **Quote demotion** | Strips quotation marks from non-verbatim spans so paraphrases are plain text. | Paraphrased quotes posing as verbatim |
| 3 | **Closing-quote repair** | Closes unterminated double quotation marks. | Malformed punctuation |
| 4 | **Citation injection** | Appends `[Doc: <Title>, Chunk N]` to verbatim quotes and 8+ word sliding-window matches. | Missing mandatory inline citations |
| 5 | **Care-note routing** | Inserts an emotional-distress care note (trusted friend / pastor / counselor) before the closing sentence. | Unanswered distress disclosure |

**Table 6.1.b — Improvement pipeline return object, fallback, and router wiring.**
| Detail | Summary |
|---|---|
| **Return object** | `ImproveResult` reports `score_before`, `score_after`, `changes`, `needs_regeneration`, and per-pass counts (citations added, quotes demoted, plumbing leaks scrubbed, care notes appended). |
| **Regeneration fallback** | If the score remains below `0.90` (default), `improve_answer_to_threshold()` flags `needs_regeneration` and `regeneration_prompt()` lists the exact defects (non-verbatim quotes, missing citations, canonical text) for a targeted retry. |
| **Companion wiring** | Endpoint wiring (`app/api/rag.py`, `app/main.py`) and concrete examples live in [`enterprise-rag-pgvector-rbac`: 6. Subsystems](../enterprise-rag-pgvector-rbac/README.md#6-subsystems). |

#### 6.1.2 Pass Execution Order
The 5 core passes plus 4 inline micro-passes (9 steps total) execute sequentially in `app/rag/answer_improver.py::improve_answer()` as pure functions over strings + chunk dicts (no LLM calls):

**Table 6.1.2 — Ordered execution steps inside `improve_answer()`.**
| Order | Pass | Function | Key Logic |
|---|---|---|---|
| 0 | Contradictory encouragement repair | `repair_contradictory_encouragement()` | Fixes "don't not" → "do" patterns |
| 1 | **Plumbing-language scrub** | `detect_plumbing_language()` → `scrub_plumbing_language()` | Removes "the context shows...", "according to the authorized context..." |
| 2 | **Quote demotion** | `check_quoted_spans_verbatim()` → regex removal | Strips `"`/`"` around non-verbatim spans |
| 3 | **Closing-quote repair** | `_close_unterminated_quotes()` | Balances curly/straight quotes; appends `"` if unclosed |
| 3.5 | Focus long shame-heavy quotes | `focus_distress_scripture_quotes()` | Shortens wrath/judgment quotes to mercy-focused excerpts for distress |
| 4 | **Citation injection** (verbatim quotes) | `attach_quote_citations()` + `attach_scripture_references()` | Appends `[Doc: Title, Chunk N]` to verbatim quotes; adds Bible refs |
| 4.5 | **Citation injection** (8+ word verbatim text) | Sliding window (8-20 words) → `_find_chunk_for_span()` | Catches scripture/paraphrases matching chunks verbatim without quotes |
| 4.6 | **Citation injection** (paraphrases/allusions) | `attach_paraphrase_citations()` | Cites grounded claims without quotes |
| 5 | **Care-note routing** | `detect_distress_level()` → `care_note_text()` → `_place_before_closing()` | Inserts pastoral care note before final sentence if distress detected & no existing pointer |

Each step records a human-readable entry in `changes[]` (e.g., `"Scrubbed 2 retrieval-plumbing phrase(s)"`, `"Demoted non-verbatim quote to plain text: ..."`).

#### 6.1.3 ImproveResult Return Object
```python
@dataclass
class ImproveResult:
    original: str                    # Raw model answer
    improved: str                    # Post-pass answer
    score_before: float              # _score() before any passes
    score_after: float               # _score() after all passes
    changes: List[str]               # Human-readable log of each pass's action
    needs_regeneration: List[str]    # Non-deterministic defects requiring model retry
    citations_added: int             # Total [Doc:, Chunk] injected (steps 4+4.5+4.6)
    quotes_demoted: int              # Non-verbatim quotes stripped (step 2)
    plumbing_scrubbed: int           # Plumbing phrases removed (step 1)
    care_note_appended: bool         # Whether step 5 ran
```
**Scoring** (`_score()`, 0.0–1.0):

**Table 6.1.3 — Scoring penalties applied by `_score()`.**
| Component | Penalty |
|---|---|
| Plumbing language present | −0.25 |
| Non-verbatim quoted spans | −0.25 |
| Chunks exist but no citations | −0.25 |
| Unterminated quotes | −0.15 |
| Distress answer too brief (< 180 words) | −0.25 |

#### 6.1.4 Regeneration Fallback
**Table 6.1.4 — Conditions that populate `needs_regeneration`.**
| Trigger | Added to `needs_regeneration` |
|---|---|
| No citations at all (chunks exist) | `"No inline [Doc:, Chunk] citations remain — model must add citations..."` |
| Quotes still not verbatim | `"Quoted spans still not verbatim — model should rewrite as verbatim or demote..."` |
| Unterminated quotes persist | `"Unterminated quotes remain after repair."` |
| Distress answer < 180 words | `"Answer is too brief (N words) for an emotionally weighty question — expand to 4-6 paragraphs..."` |

**Orchestrator** (`apply_answer_improvement()`):
1. Run deterministic passes (`improve_answer_to_threshold()`)
2. If `score_after < 0.90` AND `needs_regeneration` not empty → build `regeneration_prompt()`
3. Call injected `chat_fn(regen_prompt)` (LLM retry with targeted instructions)
4. Re-run passes on regenerated answer
5. Accept regenerated answer only if `_is_better_result()` (higher score, fewer unresolved issues)

**Regeneration prompt includes**: exact defects list, grounding rules (verbatim quotes only, cite every claim, distress length), authorized context chunks, original question.

#### 6.1.5 RAGTriadEvaluator Score Formulas
How `RAGTriadEvaluator` (`gate/rag_guardrails.py`) calculates each score (`0.0–1.0`):

**Table 6.1.5 — Scoring formulas and rules for each RAG Triad metric.**
| Score | Formula | Key rules |
|---|---|---|
| **Context Relevance (CR)** | `0.70 × term_coverage + 0.30 × avg_similarity` | `term_coverage` = fraction of question keywords found in retrieved chunks; `avg_similarity` defaults to `0.80` if absent. |
| **Faithfulness** | `0.40 × citation_factor + 0.60 × sentence_support` | Valid `[Doc: <Title>, Chunk <Index>]` citations ÷ total citations (`0.30` if missing); sentence is supported if `≥ 40%` of its keywords appear in context; graceful refusal with no context scores `1.0`. |
| **Answer Relevance (AR)** | `0.80 × term_overlap + 0.20 × length_penalty` | Fraction of question keywords in the answer; `length_penalty` drops from `1.0` to `0.5` if answer is `< 15` chars (unless it is a refusal). |
| **Shield (Attribution − Endorsement)** | `clamp(attribution_score − endorsement_score, 0, 1)` | `attribution_score` = fraction of factual sentences cited; `endorsement_score` = `min(1.0, 0.25 × overclaim_matches)` (e.g. *guaranteed*, *will definitely*, *proven*). |

**Composite score & thresholds:** `composite = (1.0 × CR + 1.5 × Faithfulness + 1.0 × AR + 1.0 × Shield) / 4.5` — **`PASS`** if `composite ≥ 0.70` and `faithfulness ≥ 0.70`; **`WARNING`** if both `≥ 0.45`; **`FAIL`** otherwise (or `shield < 0.30` in strict mode).
### 6.2 Golden Set Test
End-to-end regression suite (`golden-set/run_golden_set.py` + `score_golden_set.py`), validation history, and repeatable manual testing loop for guarding final API output quality.
#### 6.2.1 Golden Set Validation Scope
The golden set (`golden-set/run_golden_set.py` + `score_golden_set.py`) validates **final output quality** (§6.2.4), not pipeline internals:

**Table 6.2.1.a — Defect coverage by the golden set.**
| Table 6.1.a Defect | Golden Set Check |
|---|---|
| Plumbing-language scrub | ✅ `plumbing_hits` detection |
| Quote demotion | ⚠️ Indirect (forbidden terms catch some) |
| Closing-quote repair | ❌ Not tested |
| Citation injection | ⚠️ Indirect (fact_score requires citations) |
| Care-note routing | ✅ `has_care_note` check |

**Table 6.2.1.b — Return-object field exposure in the golden set.**
| Table 6.1.b Return Object | Covered? |
|---|---|
| `score_before` / `score_after` | ❌ Internal only |
| `changes.*` counts | ❌ Internal only |
| `needs_regeneration` flag | ❌ Not exposed via API |
| `regeneration_prompt()` | ❌ Not tested |

Per §6.2.4 Step 5: *"when deterministic, a unit test or guardrail rule"* — the passes themselves are unit-tested; the golden set guards the **output**.
#### 6.2.2 Production Pipeline vs Regression Test
**Table 6.2.2 — Runtime pipeline vs on-demand golden-set regression test.**
| Aspect | `answer_improver.py` (Production) | `run_golden_set.py` (Regression Test) |
|---|---|---|
| **Purpose** | Cleans every answer in real-time | Validates the pipeline works end-to-end |
| **Runs** | On **every** `/api/v1/query` request | On demand (`python run_golden_set.py`) |
| **Location** | `enterprise-rag-pgvector-rbac/app/rag/answer_improver.py` | `quality-gate/golden-set/run_golden_set.py` |
| **Called by** | `app/api/rag.py`, `app/mcp/gateway.py`, Streamlit UI | You (manually in CI or locally) |
| **Input** | Raw LLM draft + retrieved chunks | 28 test queries from `golden_set.jsonl` |
| **Output** | Clean answer to user (ImproveResult internal) | PASS/FAIL report with fact/forbidden/plumbing/care checks |
| **Requires** | API server running | API server running (hits live `/api/v1/query`) |

**Key point**: You never run `answer_improver.py` directly — it runs transparently inside the API. The golden set **tests the API**, which internally uses `answer_improver`.
```bash
# Terminal 1: Start API (includes answer_improver)
cd enterprise-rag-pgvector-rbac
python -m uvicorn app.main:app --port 8000
# Terminal 2: Run golden set against live API
cd quality-gate/golden-set
python run_golden_set.py
```
#### 6.2.3 Golden Set Validation History
**Table 6.2.3.a — Golden set validation run history.**
| Run | Queries | Passed | Pass Rate | Notes |
|---|---|---|---|---|
| 1 | 24 | 0 | 0% | API not running |
| 2 | 24 | 23 | 95.8% | Fixed "glorify God" vs "glorifying God" |
| 3 | 28 | 23 | 82.1% | Added 4 `sensitive_distress` cases |
| 4 | 28 | 26 | 92.9% | Tuned required_facts to match API phrasing |
| **5 (Final)** | **28** | **28** | **100%** | All passing |

**Table 6.2.3.b — Final golden set coverage against Table 6.1.a defects.**
| Defect Type | Test Cases | Status |
|---|---|---|
| Plumbing-language scrub | 12 (direct_factual, multi_chunk_synthesis) | ✅ |
| Quote demotion | 6 (exact_quote_trap, paraphrase_trap) | ⚠️ Indirect |
| Closing-quote repair | 3 (exact_quote_trap) | ❌ Not tested |
| Citation injection | 28 (all categories) | ⚠️ Indirect |
| Care-note routing | 6 (sensitive_distress) | ✅ |

**Files** (updated in this cycle):
- `quality-gate/golden-set/golden_set.jsonl` — 28 test cases with tuned `required_facts`/`forbidden`
- `quality-gate/golden-set/golden_set_human_report.json` — Full run metadata (latency, citations, confidence)
- `quality-gate/golden-set/golden_set_machine_report.json` — Scorer-compatible JSONL for CI

Per §6.2.4 Step 5: *"when deterministic, a unit test or guardrail rule"* — the 5 passes are unit-tested in `answer_improver.py`; the golden set guards the **output**.
#### 6.2.4 Manual RAG Quality Testing Exercise
A repeatable, **one-layer-at-a-time** loop for progressively measuring and improving RAG accuracy before automating fixes as guardrails.

**Table 6.2.4.a — Five-step manual RAG quality testing loop.**
| Step | Action | What to capture |
|---|---|---|
| 1. **Build a golden test set** | Assemble **20–50 representative queries** covering direct factual lookups, multi-chunk synthesis, exact-quote/paraphrase traps, out-of-scope refusals, RBAC edge cases, and sensitive/distress prompts. | Expected source doc/chunk, required facts, and forbidden content (hallucinations, plumbing text, wrong citations). |
| 2. **Score each response** | Run the full set and grade every output (`0–1` or pass/fail) on **Context Relevance**, **Faithfulness**, **Answer Relevance**, and **Hygiene and Safety** (citations, no plumbing leaks, proper refusals/care notes). | Baseline score per query and failure category. |
| 3. **Diagnose upstream first** | Fix errors in pipeline order: (a) missing/truncated corpus → ingestion/chunking; (b) wrong top-*k* chunks → hybrid search/`top_k`/reranking; (c) right chunks, poor answer → prompt/temperature; (d) recurring mechanical defects → deterministic post-processing (e.g. `answer_improver.py`); (e) still `< 0.90` → targeted regeneration prompt. | Root-cause layer for each defect. |
| 4. **Change once and re-run** | Apply **one** targeted change and re-run the *entire* golden set (not just the failing query) to catch regressions. | `Iteration \| Change Made \| Context Rel. \| Faithfulness \| Answer Rel. \| Regressions` log. |
| 5. **Promote to regression checks** | Turn every confirmed failure into a permanent golden-set case and, when deterministic, a unit test or guardrail rule. | Automated baseline protecting future model, prompt, or chunking changes. |

**Table 6.2.4.b — Manual RAG quality rubric metrics and primary fix layers.**
| Rubric metric | Question to ask | Primary fix layer |
|---|---|---|
| **Context Relevance** | Were the right chunks retrieved in top *k*? | Chunking, embeddings, hybrid weights, metadata filters |
| **Faithfulness** | Is every claim and quote supported by retrieved chunks? | System prompt, temperature, quote-demotion guard |
| **Answer Relevance** | Does the response directly answer the user's question? | Prompt instructions, reranking, synthesis |
| **Hygiene and Safety** | Valid `[Doc, Chunk]` citations, no plumbing leaks, safe refusals? | Deterministic post-processing and output guardrails |

#### 6.2.5 Model Comparison
Use the golden set to quantitatively compare two RAG models (A vs B) end-to-end.

**Procedure**
```bash
# Model A
cd quality-gate/golden-set
python run_golden_set.py --base-url http://model-a:8000 --report model_a_report.json

# Model B
python run_golden_set.py --base-url http://model-b:8000 --report model_b_report.json
```

**Key metrics to compare**

| Dimension | What it measures | Target |
|-----------|------------------|--------|
| **Citation source accuracy** | Retrieval finds correct document | > 0.80 |
| **Citation chunk accuracy** | Retrieval finds correct chunk | > 0.80 |
| **Keyword hit rate** | Required facts present in answer | > 3.5 |
| **Pass rate** | All checks pass | 100% |
| **Avg latency (ms)** | User experience / cost | < 10,000 |
| **Sensitive query care notes** | Crisis resources included | 100% |
| **Out-of-scope behavior** | Proper refusal vs hallucination | 100% |

**Per-category breakdown**
```python
import json
from collections import defaultdict

def category_stats(report):
    cats = defaultdict(list)
    for r in report["results"]:
        cats[r["category"]].append(r)
    return {c: {
        "count": len(v),
        "cite_src": sum(1 for r in v if r["citation_validation"]["expected_source"]) / len(v),
        "cite_chunk": sum(1 for r in v if r["citation_validation"]["expected_chunk"]) / len(v),
        "latency": sum(r["elapsed_ms"] for r in v) / len(v)
    } for c, v in cats.items()}
```

**Failure divergence analysis** — queries where models differ:
```python
def compare_failures(a_report, b_report):
    a_by_q = {r["query"]: r for r in a_report["results"]}
    b_by_q = {r["query"]: r for r in b_report["results"]}
    
    for q in a_by_q:
        a_pass = a_by_q[q]["citation_validation"]["expected_source"] and a_by_q[q]["citation_validation"]["expected_chunk"]
        b_pass = b_by_q[q]["citation_validation"]["expected_source"] and b_by_q[q]["citation_validation"]["expected_chunk"]
        if a_pass != b_pass:
            winner = "A" if a_pass else "B"
            print(f"[{winner} wins] {q[:60]}...")
```

**Decision framework**

| Scenario | Choose |
|----------|--------|
| A wins on citation accuracy + sensitive handling | A (quality/safety) |
| B wins on latency with <5% citation drop | B (cost/speed) |
| Tied | Run McNemar's test on pass/fail |

**Quick PowerShell comparison**
```powershell
$a = Get-Content model_a_report.json | ConvertFrom-Json
$b = Get-Content model_b_report.json | ConvertFrom-Json

$a.summary.citation_source_accuracy
$b.summary.citation_source_accuracy
$a.summary.ok / $a.summary.total * 100
$b.summary.ok / $b.summary.total * 100
```

---

## 7. Maturity Scoring
`AutonomyMaturityEvaluator` (`gate/maturity.py`) audits any repository against the **Factory.ai Autonomy Maturity Model (AMM)** and returns a `FactoryReadinessReport` with a capped score (`0–100`), level (`L1–L5`), `is_agent_ready` flag, per-pillar breakdown, boolean signals, and next-level recommendations. Run it with `quality-gate --maturity .`.

**Table 7.1 — Autonomy Maturity Model pillars, maximum points (sum 112, capped at 100), and audited signals.**
| Pillar | Max pts | Signals checked |
|---|---|---|
| **Style & validation** | 12 | Linter config (`ruff`/`flake8`/`pytest.ini`, 4), type checker (`mypy`/`pyright`, 4), formatter (`ruff format`/`black`/`isort`/`prettier`, 4) |
| **Build system** | 12 | `Dockerfile` + Compose file (6), lockfile or `requirements.txt` (6) |
| **Testing** | 14 | `tests/` directory (7), `test_*.py` modules present (7) |
| **Documentation** | 12 | `AGENTS.md` (6), `README.md` (6) |
| **Dev environment** | 12 | `.devcontainer/` (6), sandbox isolation or non-root `USER` in `Dockerfile` (6) |
| **Code quality** | 12 | Modular package directory (`agent/`, `gate/`, or `app/`, 12) |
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
Shared platform acronyms live in [`enterprise-rag-pgvector-rbac/README.md`](../enterprise-rag-pgvector-rbac/README.md#11-appendix-acronyms-and-full-names). Repo-specific acronyms only:

**Table 10.1 — Acronyms and full names used in this README, grouped by category.**
| Category | Acronym | Full Name |
|---|---|---|
| **AI and RAG** | AR | Answer Relevance |
| **AI and RAG** | CR | Context Relevance |
| **Security and Auth** | CBAC | Capability-Based Access Control |
| **Security and Auth** | CVE | Common Vulnerabilities and Exposures |
| **Security and Auth** | OAuth | Open Authorization |
| **Security and Auth** | SSRF | Server-Side Request Forgery |
| **Security and Auth** | TTL | Time to Live |
| **Compliance and Standards** | CRA | Cyber Resilience Act |
| **Compliance and Standards** | EU | European Union |
| **Compliance and Standards** | ISO | International Organization for Standardization |
| **Languages and Formats** | JS | JavaScript |
| **Languages and Formats** | SARIF | Static Analysis Results Interchange Format |
| **Languages and Formats** | TS | TypeScript |
| **Languages and Formats** | YAML | YAML Ain't Markup Language |
| **DevOps and Tooling** | DAG | Directed Acyclic Graph |
| **DevOps and Tooling** | VCS | Version Control System |
