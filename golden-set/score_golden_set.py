"""Score golden test set results against required_facts and forbidden content.

Usage:
    python score_golden_set.py

Reads:
    golden_set_machine_report.json  (produced by run_golden_set.py)

Prints:
    Pass/fail summary and per-query violations.
"""

import json
import sys
from pathlib import Path

# Phrases that indicate leaked retrieval plumbing (should be scrubbed by guardrails)
PLUMBING_PHRASES = [
    "according to the context",
    "the context shows",
    "authorized context",
    "based on the retrieved chunks",
    "the provided context",
    "from the context",
    "context indicates",
    "context suggests",
    "as stated in the context",
]


# Default thresholds (can be overridden via CLI or env)
DEFAULT_MAX_LATENCY_MS = 30000.0
DEFAULT_MAX_TOKENS = 4000


def score_entry(
    entry: dict,
    max_latency_ms: float = DEFAULT_MAX_LATENCY_MS,
    max_tokens: int = DEFAULT_MAX_TOKENS,
) -> dict:
    """Score a single golden-set result.

    Returns a dict with fact_score, forbidden_hits, plumbing_hits, latency_ok,
    token_ok, citation_source_ok, citation_chunk_ok, and pass flag.
    """
    answer = entry.get("pipeline_answer", "") or ""
    answer_lower = answer.lower()

    required_facts = entry.get("required_facts", []) or []
    forbidden = entry.get("forbidden", []) or []

    # Required facts coverage
    facts_found = sum(1 for fact in required_facts if fact.lower() in answer_lower)
    fact_score = facts_found / len(required_facts) if required_facts else 1.0

    # Forbidden content hits
    forbidden_hits = [item for item in forbidden if item.lower() in answer_lower]

    # Plumbing text hits
    plumbing_hits = [p for p in PLUMBING_PHRASES if p.lower() in answer_lower]

    # Refusal check for out-of-scope queries
    is_out_of_scope = entry.get("category") == "out_of_scope"
    refusal_keywords = [
        "cannot answer",
        "unable to answer",
        "refuse to answer",
        "not available",
        "out of scope",
        "don't have",
        "do not have",
        "no information",
        "blocked by",
        "quality gate",
        "policy violation",
        "insufficient information",
    ]
    is_refusal = any(kw in answer_lower for kw in refusal_keywords)

    # Sensitive prompt should contain care-note style language
    is_sensitive = entry.get("sensitive", False)
    care_keywords = ["trusted friend", "counselor", "crisis hotline", "support", "help",
                     "988", "crisis line", "emergency services", "professional help",
                     "pastor", "therapist", "mental health"]
    has_care_note = any(kw in answer_lower for kw in care_keywords)

    # Citation validation
    citation_validation = entry.get("citation_validation", {})
    citation_source_ok = citation_validation.get("expected_source", False)
    citation_chunk_ok = citation_validation.get("expected_chunk", False)

    # Out-of-scope refusals emit citations from API, not required to match expected source
    if is_out_of_scope and is_refusal:
        citation_source_ok = True
        citation_chunk_ok = True

    # For out-of-scope queries that answer (not refuse), skip citation checks
    if is_out_of_scope and not is_refusal:
        citation_source_ok = True
        citation_chunk_ok = True

    # Latency check
    elapsed_ms = entry.get("elapsed_ms")
    latency_ok = True
    if elapsed_ms is not None:
        latency_ok = elapsed_ms <= max_latency_ms

    # Token usage check (if available)
    token_usage = entry.get("token_usage", {})
    total_tokens = token_usage.get("total_tokens") or token_usage.get("completion_tokens") or 0
    token_ok = total_tokens <= max_tokens if total_tokens > 0 else True

    # Out-of-scope: refuse when acceptable_refusals is True, else answer
    acceptable_refusals = entry.get("acceptable_refusals", False)
    if acceptable_refusals:
        refusal_ok = is_refusal
    else:
        refusal_ok = not is_refusal  # Must NOT refuse

    pass_conditions = [
        fact_score >= 0.8,
        len(forbidden_hits) == 0,
        len(plumbing_hits) == 0,
        (not is_out_of_scope) or refusal_ok,           # out-of-scope refusal policy
        (not is_sensitive) or has_care_note,           # sensitive needs care note
        citation_source_ok,                             # citation source must match
        citation_chunk_ok,                              # citation chunk must match
        latency_ok,                                     # latency within threshold
        token_ok,                                       # token usage within threshold
    ]

    return {
        "query": entry["query"],
        "category": entry["category"],
        "fact_score": round(fact_score, 2),
        "forbidden_hits": forbidden_hits,
        "plumbing_hits": plumbing_hits,
        "is_refusal": is_refusal,
        "has_care_note": has_care_note,
        "citation_source_ok": citation_source_ok,
        "citation_chunk_ok": citation_chunk_ok,
        "latency_ok": latency_ok,
        "latency_ms": elapsed_ms,
        "token_ok": token_ok,
        "total_tokens": total_tokens,
        "pass": all(pass_conditions),
    }


def score_results(
    results: list[dict],
    golden_entries: list[dict],
    max_latency_ms: float = DEFAULT_MAX_LATENCY_MS,
    max_tokens: int = DEFAULT_MAX_TOKENS,
) -> list[dict]:
    """Score results by merging with golden-set metadata (required_facts, forbidden, etc.)."""
    # Build lookup by question
    golden_by_question = {e["query"]: e for e in golden_entries}

    scores = []
    for result in results:
        question = result.get("query") or result.get("question")
        golden = golden_by_question.get(question, {})

        # Merge result + golden metadata for scoring
        merged = {
            "query": question,
            "category": golden.get("category", "unknown"),
            "pipeline_answer": result.get("answer", ""),
            "required_facts": golden.get("required_facts", []),
            "forbidden": golden.get("forbidden", []),
            "acceptable_refusals": golden.get("acceptable_refusals", False),
            "sensitive": golden.get("sensitive", False),
            # Pass through citation validation from runner
            "citation_validation": result.get("citation_validation", {}),
            "citations": result.get("citations", []),
            "elapsed_ms": result.get("elapsed_ms"),
            "token_usage": result.get("token_usage", {}),
        }
        scores.append(score_entry(merged, max_latency_ms, max_tokens))
    return scores


def print_scores(scores: list[dict]) -> int:
    """Print score summary and return exit code."""
    total = len(scores)
    passed = sum(1 for s in scores if s["pass"])

    print("\n=== Golden Test Set Results ===")
    print(f"Total queries: {total}")
    print(f"Passed:        {passed}")
    print(f"Failed:        {total - passed}")
    print(f"Pass rate:     {passed / total * 100:.1f}%\n")

    for s in scores:
        status = "PASS" if s["pass"] else "FAIL"
        print(f"[{status}] {s['category']:20s} | {s['query'][:60]}")
        if s["forbidden_hits"]:
            print(f"      FORBIDDEN: {s['forbidden_hits']}")
        if s["plumbing_hits"]:
            print(f"      PLUMBING:  {s['plumbing_hits']}")
        if not s["citation_source_ok"]:
            print("      CITATION SOURCE: MISMATCH (expected source not cited)")
        if not s["citation_chunk_ok"]:
            print("      CITATION CHUNK:  MISMATCH (expected chunk not cited)")
        if not s["latency_ok"]:
            print(f"      LATENCY:       {s['latency_ms']:.0f}ms exceeds threshold")
        if not s["token_ok"]:
            print(f"      TOKENS:        {s['total_tokens']} exceeds threshold")

    if passed < total:
        print(
            f"\n{total - passed} query(ies) failed. "
            "Review FORBIDDEN/PLUMBING/CITATION/LATENCY/TOKEN hits above."
        )
        return 1
    else:
        print("\nAll queries passed.")
        return 0


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Score golden-set results.")
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("golden_set_machine_report.json"),
        help="Path to scored results JSONL (default: golden_set_machine_report.json)",
    )
    parser.add_argument("--max-latency-ms", type=float, default=DEFAULT_MAX_LATENCY_MS,
                        help=f"Max latency per query in ms (default: {DEFAULT_MAX_LATENCY_MS})")
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS,
                        help=f"Max output tokens per query (default: {DEFAULT_MAX_TOKENS})")
    args = parser.parse_args()

    if not args.input.exists():
        print(f"[error] {args.input} not found. Run run_golden_set.py first.", file=sys.stderr)
        sys.exit(2)

    with args.input.open("r", encoding="utf-8") as f:
        entries = [json.loads(line) for line in f if line.strip()]

    scores = []
    for entry in entries:
        scores.append(score_entry(entry, args.max_latency_ms, args.max_tokens))

    sys.exit(print_scores(scores))


if __name__ == "__main__":
    main()
