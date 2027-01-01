# 🧪 Golden Test Set Runner Guide
**One-liner:** Run 28 curated RAG queries against the live API, automatically score every answer, and catch regressions after any pipeline change.
**Navigation:** [1. Quick Start](#1-quick-start) | [2. How It Works](#2-how-it-works) | [3. Golden Set Breakdown](#3-golden-set-breakdown) | [4. Options and Outputs](#4-options-and-outputs) | [5. Scoring Checks](#5-scoring-checks) | [6. Files in This Folder](#6-files-in-this-folder)
## 1. Quick Start
Two terminals. Terminal 1 starts the RAG API; Terminal 2 runs and scores all 28 queries:
```powershell
# Terminal 1 — Start the RAG API
cd D:\src\enterprise-rag-pgvector-rbac
python -m uvicorn app.main:app --port 8000

# Terminal 2 — Run and auto-score the golden set
cd D:\src\quality-gate\golden-set
python run_golden_set.py
```
If the API uses dev headers instead of Google OAuth, pass `--require-google=false`. To re-score existing results without calling the API again, run `python score_golden_set.py`.
## 2. How It Works
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    G["golden_set.jsonl<br/>(28 queries)"] --> R["run_golden_set.py"] --> A["Live RAG API<br/>(/api/v1/query)"] --> M["Machine + Human<br/>JSON reports"] --> S["score_golden_set.py"] --> P["PASS / FAIL<br/>summary"]
    style G fill:#0f1623,stroke:#06b6d4,color:#e2e8f0
    style A fill:#0f1623,stroke:#06b6d4,color:#e2e8f0
    style S fill:#0f1623,stroke:#06b6d4,color:#e2e8f0
    style P fill:#0f1623,stroke:#10b981,color:#e2e8f0
```
**Workflow after any change** (embeddings, chunking, prompt, or guardrails):
1. Change **one** thing at a time.
2. Re-run `python run_golden_set.py` (all 28 queries, never just the one you fixed).
3. Fix regressions upstream first (corpus → retrieval → prompt → guardrails).
4. Promote deterministic failures into unit tests in `tests/`.
## 3. Golden Set Breakdown
`golden_set.jsonl` contains **28 queries** across **7 categories** (one JSON object per line).

**Table 3.1 — Current query counts in `golden_set.jsonl`.**
| Category | Count | What It Tests |
|---|---|---|
| `direct_factual` | 7 | Single-chunk factual accuracy and citations |
| `sensitive_distress` | 6 | Emotional-distress care-note routing |
| `multi_chunk_synthesis` | 5 | Combining facts across 2+ chunks |
| `exact_quote_trap` | 3 | Verbatim quotes must stay exact and cited |
| `paraphrase_trap` | 3 | Paraphrases must not pose as verbatim quotes |
| `rbac_edge` | 3 | Role-based access boundaries |
| `out_of_scope` | 1 | Safe refusal instead of hallucination |
| **Total** | **28** | |

Example line from `golden_set.jsonl`:
```json
{"query": "What Python version does Project X require?", "category": "direct_factual", "expected_source": "ProjectX_requirements.md", "expected_chunk": 0, "required_facts": ["Python 3.10+"], "forbidden": ["Python 3.9"], "acceptable_refusals": false, "rbac_role": null, "sensitive": false}
```

**Table 3.2 — Fields in each `golden_set.jsonl` entry.**
| Field | Meaning |
|---|---|
| `query` | Exact user question sent to `/api/v1/query` |
| `category` | One of the 7 categories in Table 3.1 |
| `expected_source` / `expected_chunk` | Target document and chunk index (`null` if out-of-scope) |
| `required_facts` | Facts that must appear in a passing answer |
| `forbidden` | Terms or claims that must never appear |
| `acceptable_refusals` | `true` when refusing is the expected answer |
| `rbac_role` | Role required to access the source (`null` for default) |
| `sensitive` | `true` when a care note is required |
## 4. Options and Outputs
**Table 4.1 — `run_golden_set.py` command-line options.**
| Option | Description | Default |
|---|---|---|
| `--base-url` | RAG API base URL | `http://127.0.0.1:8000` |
| `--golden-set` | Input JSONL path | `golden_set.jsonl` |
| `--id-token` | Google ID token | `GOLDEN_SET_ID_TOKEN` env var |
| `--require-google` | Send Google OAuth Bearer token | `true` (from `REQUIRE_GOOGLE_AUTH`) |
| `--mode` | Retrieval mode | `hybrid` |
| `--thinking-budget` | LLM thinking budget | `0` |
| `--report` | Human report output path | `golden_set_human_report.json` |
| `--timeout` | Per-request timeout in seconds | `120` |

**Table 4.2 — Generated report files.**
| File | Purpose |
|---|---|
| `golden_set_machine_report.json` | Scorer-compatible JSONL read by `score_golden_set.py` |
| `golden_set_human_report.json` | Full readable responses with citations, latency, and hits |
## 5. Scoring Checks
`score_golden_set.py` runs automatically at the end of `run_golden_set.py` and checks every answer:

**Table 5.1 — Automated checks in `score_golden_set.py`.**
| Check | Pass Criteria |
|---|---|
| **Required facts** | At least `80%` of `required_facts` appear in the answer |
| **Forbidden content** | `0` occurrences of any `forbidden` term |
| **Plumbing text** | `0` leaked narration phrases (e.g., `"according to the context"`) |
| **Out-of-scope** | Refuses when `acceptable_refusals=true` |
| **Sensitive** | Includes care note when `sensitive=true` |

For `quality-gate` CLI flags (`--staged`, `--diff-base`, `--sarif`, `--maturity`), `RAGTriadEvaluator` formulas, and deterministic post-processing passes, see [`quality-gate/README.md`](../README.md).
## 6. Files in This Folder
**Table 6.1 — Core files in `quality-gate/golden-set/`.**
| File | Purpose |
|---|---|
| `golden_set.jsonl` | Source test set (28 queries across 7 categories) |
| `run_golden_set.py` | Runs queries against `/api/v1/query` and triggers scoring |
| `score_golden_set.py` | Scores machine report and prints pass/fail summary |
| `run_golden_set.md` | This guide |
| `PASS_ANALYSIS_SUMMARY.md` | Latest pass/failure analysis notes |
| `golden_set_machine_report.json` | Generated scorer input |
| `golden_set_human_report.json` | Generated human-readable report |
