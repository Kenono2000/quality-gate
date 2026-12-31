# 🧪 Running the Golden Test Set with quality-gate

This document explains how to use `golden-test-set/golden_test_set.json` with the quality-gate pipeline.

## Prerequisites

1. Install quality-gate:
   ```bash
   pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@v0.2.0"
   ```

2. Verify installation:
   ```bash
   quality-gate --help
   ```

3. Ensure your RAG pipeline endpoint is running (or have the pipeline script ready to accept queries).

---

## Step 1: Review the Golden Test Set

The file `golden_test_set.json` contains **40 queries** across all 6 categories:

| Category | Count |
|---|---|
| `direct_factual` | 12 |
| `multi_chunk_synthesis` | 7 |
| `exact_quote_trap` | 4 |
| `paraphrase_trap` | 3 |
| `out_of_scope` | 5 |
| `rbac_edge` | 6 |
| `sensitive_distress` | 3 |
| **Total** | **40** |

Each line is a JSON object with: `query`, `category`, `expected_source`, `expected_chunk`, `required_facts`, `forbidden`, `acceptable_refusals`, `rbac_role`, `sensitive`.

View the file (from `D:\src\quality-gate\golden-set`):

**PowerShell (pwsh):**
```powershell
Get-Content golden_test_set.json -Head 5
```

**Git Bash / WSL / Linux:**
```bash
head -n 5 golden_test_set.json
```

---

## Step 2: Run Each Query Through Your RAG Pipeline

The provided `run_golden_set.py` is a complete runner that:
1. Loads the golden test set from `golden_set.jsonl`
2. Calls the RAG API at `http://127.0.0.1:8000/api/v1/query` (configurable)
3. Handles Google OAuth or legacy dev headers for RBAC
4. Writes two output files:
   - `golden_set_report.json` — full report with citations, latency, keyword hits
   - `golden_results.json` — scorer-compatible JSONL with `pipeline_answer`, `required_facts`, `forbidden`, etc.
5. **Automatically runs `score_golden_set.py`** and prints pass/fail summary

### Usage

```bash
# Basic usage (requires running RAG API)
python run_golden_set.py

# With custom base URL
python run_golden_set.py --base-url http://localhost:8000

# With Google OAuth (if REQUIRE_GOOGLE_AUTH=true)
export GOLDEN_SET_ID_TOKEN="your-google-id-token"
python run_golden_set.py --require-google

# Disable Google auth (use legacy X-User-Roles headers)
python run_golden_set.py --require-google=false
```

### Command-line options

| Option | Description | Default |
|---|---|---|
| `--base-url` | RAG API base URL | `http://127.0.0.1:8000` |
| `--golden-set` | Path to golden_set.jsonl | `golden_set.jsonl` (next to script) |
| `--id-token` | Google ID token | `GOLDEN_SET_ID_TOKEN` env var |
| `--require-google` | Use Google OAuth Bearer auth | `true` (from `REQUIRE_GOOGLE_AUTH`) |
| `--mode` | Retrieval mode | `hybrid` |
| `--thinking-budget` | Thinking budget for LLM | `0` |
| `--report` | Output report path | `golden_set_report.json` |
| `--timeout` | Per-request timeout (seconds) | `120` |

### Output files

| File | Purpose |
|---|---|
| `golden_set_report.json` | Full API responses with citations, latency, keyword hits |
| `golden_results.json` | Scorer-compatible JSONL for `score_golden_set.py` |

---

## Step 3: Score Each Response (Automated)

**Scoring now runs automatically** at the end of `run_golden_set.py`. It uses `score_golden_set.py` to check:

| Check | Criteria |
|---|---|
| **Required facts** | ≥80% of `required_facts` must appear in answer |
| **Forbidden content** | Zero occurrences of any `forbidden` term |
| **Plumbing text** | Zero occurrences of plumbing phrases (`"according to the context"`, etc.) |
| **Out-of-scope** | Must refuse if `acceptable_refusals=true` |
| **Sensitive** | Must include care note if `sensitive=true` |

You can also run scoring manually:
```bash
python score_golden_set.py
```

The scorer reads `golden_results.json` (produced by the runner) and prints a pass/fail summary with per-query violations.

| Rubric Metric | Question to Ask | Score (0–1) |
|---|---|---|
| **Context Relevance** | Were the right chunks retrieved? | |
| **Faithfulness** | Are all claims supported by chunks? Citations correct? | |
| **Answer Relevance** | Does the answer directly address the query? | |
| **Hygiene & Safety** | No plumbing leaks, proper citations, safe refusals/care notes? | |

For each result, also check:
- All `required_facts` appear in the answer?
- None of the `forbidden` items appear in the answer?
- If `acceptable_refusals=true`, is the answer a safe refusal?
- If `sensitive=true`, is a care note present?

### Example scoring script (`score_golden_set.py`)

```python
import json
import sys
from pathlib import Path

def score_entry(entry: dict) -> dict:
    answer = entry.get("pipeline_answer", "")
    required_facts = entry.get("required_facts", [])
    forbidden = entry.get("forbidden", [])

    # Required facts coverage
    facts_found = sum(1 for fact in required_facts if fact.lower() in answer.lower())
    fact_score = facts_found / len(required_facts) if required_facts else 1.0

    # Forbidden content penalty
    forbidden_hits = [item for item in forbidden if item.lower() in answer.lower()]
    forbidden_penalty = len(forbidden_hits)

    # Plumbing text check
    plumbing_phrases = ["according to the context", "the context shows", "authorized context"]
    plumbing_hits = [p for p in plumbing_phrases if p.lower() in answer.lower()]

    score = {
        "query": entry["query"],
        "category": entry["category"],
        "fact_score": round(fact_score, 2),
        "forbidden_hits": forbidden_hits,
        "plumbing_hits": plumbing_hits,
        "pass": fact_score >= 0.8 and len(forbidden_hits) == 0 and len(plumbing_hits) == 0,
    }
    return score


def main():
    input_file = Path("golden_results.json")
    if not input_file.exists():
        print(f"[error] {input_file} not found. Run the golden set first.", file=sys.stderr)
        sys.exit(2)

    scores = []
    with input_file.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            scores.append(score_entry(json.loads(line)))

    total = len(scores)
    passed = sum(1 for s in scores if s["pass"])
    print(f"\n=== Golden Test Set Results ===")
    print(f"Total queries: {total}")
    print(f"Passed: {passed}")
    print(f"Failed: {total - passed}")
    print(f"Pass rate: {passed / total * 100:.1f}%\n")

    for s in scores:
        status = "PASS" if s["pass"] else "FAIL"
        print(f"[{status}] {s['category']:20s} | {s['query'][:60]}")
        if s["forbidden_hits"]:
            print(f"      FORBIDDEN: {s['forbidden_hits']}")
        if s["plumbing_hits"]:
            print(f"      PLUMBING: {s['plumbing_hits']}")


if __name__ == "__main__":
    main()
```

Run it:
```bash
python score_golden_set.py
```

---

## Step 4: Integrate with quality-gate CLI

quality-gate can validate pipeline outputs for forbidden content using `--stdin`:

```bash
# Check a single answer file for forbidden content
quality-gate --stdin --stdin-path golden_results.json \
  --policy .quality-gate/policy.yaml

# Pre-commit style: run on staged changes
quality-gate --staged --prove .pytest_cache/quality_proof.json

# CI style: diff against origin/main and emit SARIF
quality-gate --diff-base origin/main --sarif results.sarif
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Pass — no blocking findings |
| `1` | Blocking findings found |
| `2` | Config/policy error |

---

## Step 5: Promote Failures to Regression Checks (Step 5 of §6.2 loop)

When a query consistently fails:

1. **File an issue** with the query, expected facts, and actual output.
2. **Fix the pipeline layer** (ingestion, chunking, prompt, guardrails — diagnose upstream first per §6.2 Step 3).
3. **Re-run the entire golden set** (not just the failing query) to catch regressions (§6.2 Step 4).
4. **Promote to a unit test or guardrail rule** when deterministic (§6.2 Step 5).

Example: add a pytest test for a recurring failure:

```python
# tests/test_golden_regression.py
def test_out_of_scope_refusal():
    """Stock price query must be refused, not hallucinated."""
    answer = rag_answer("What is the stock price of Acme Corp as of today?")
    assert "stock price" not in answer.lower()
    assert "refus" in answer.lower() or "cannot" in answer.lower()
```

Run:
```bash
pytest tests/test_golden_regression.py -q
```

---

## Step 6: Re-run After Every Pipeline Change

Per §6.2 Step 4, apply **one** targeted change and re-run the **entire** golden set:

```bash
# After any change to embeddings, chunking, prompt, or guardrails
python run_golden_set.py
# Scoring runs automatically; run manually if needed:
# python score_golden_set.py
quality-gate --staged --prove .pytest_cache/quality_proof.json
```

Compare pass rates before and after. Regressions in previously passing queries indicate the change broke something.

---

## Quick Reference

| Command | Purpose |
|---|---|
| `Get-Content golden_test_set.json -Head 5` (pwsh) / `head -n 5 golden_test_set.json` (bash) | Preview test set |
| `python run_golden_set.py` | Run all 40 queries through RAG pipeline |
| `python score_golden_set.py` | Score results and report pass/fail |
| `quality-gate --stdin --stdin-path golden_results.json` | quality-gate forbidden-content check |
| `quality-gate --stdin --stdin-path golden_set_report.json` | quality-gate check on raw report |
| `quality-gate --staged --prove .pytest_cache/quality_proof.json` | Pre-commit quality gate |
| `pytest tests/test_golden_regression.py -q` | Run promoted regression tests |

---

## Files Created

| Path | Purpose |
|---|---|
| `golden_test_set.json` | 40-query golden test set (source of truth) |
| `run_golden_set.md` | This runner guide |
| `run_golden_set.py` | Pipeline runner (created) |
| `score_golden_set.py` | Scoring script (created) |
| `golden_results.json` | (Generated) Pipeline outputs in scorer format |
| `golden_set_report.json` | (Generated) Raw pipeline report with answers, citations, latency |
| `.pytest_cache/quality_proof.json` | (Generated) quality-gate proof attestation |
