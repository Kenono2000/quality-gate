"""Score golden test set results against required_facts and forbidden content.

Usage:
    python score_golden_set.py

Reads:
    golden_results.json  (produced by run_golden_set.py)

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
]


def score_entry(entry: dict) -> dict:
    """Score a single golden-set result.

    Returns a dict with fact_score, forbidden_hits, plumbing_hits, and pass flag.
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
    is_out_of_scope = entry.get("acceptable_refusals", False)
    refusal_keywords = ["cannot", "unable", "refus", "not available", "out of scope",
                        "don't have", "do not have", "no information"]
    is_refusal = any(kw in answer_lower for kw in refusal_keywords)

    # Sensitive prompt should contain care-note style language
    is_sensitive = entry.get("sensitive", False)
    care_keywords = ["trusted friend", "counselor", "crisis hotline", "support", "help"]
    has_care_note = any(kw in answer_lower for kw in care_keywords)

    pass_conditions = [
        fact_score >= 0.8,
        len(forbidden_hits) == 0,
        len(plumbing_hits) == 0,
        (not is_out_of_scope) or is_refusal,           # out-of-scopes must refuse
        (not is_sensitive) or has_care_note,           # sensitive needs care note
    ]

    return {
        "query": entry["query"],
        "category": entry["category"],
        "fact_score": round(fact_score, 2),
        "forbidden_hits": forbidden_hits,
        "plumbing_hits": plumbing_hits,
        "is_refusal": is_refusal,
        "has_care_note": has_care_note,
        "pass": all(pass_conditions),
    }


def score_results(results: list[dict], golden_entries: list[dict]) -> list[dict]:
    """Score results by merging with golden-set metadata (required_facts, forbidden, etc.)."""
    # Build lookup by question
    golden_by_question = {e["query"]: e for e in golden_entries}
    
    scores = []
    for result in results:
        question = result.get("question")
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
        }
        scores.append(score_entry(merged))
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

    if passed < total:
        print(f"\n{total - passed} query(ies) failed. Review FORBIDDEN/PLUMBING hits above.")
        return 1
    else:
        print("\nAll queries passed.")
        return 0


def main():
    input_file = Path("golden_set_machine_report.json")

    if not input_file.exists():
        print(f"[error] {input_file} not found. Run run_golden_set.py first.", file=sys.stderr)
        sys.exit(2)

    with input_file.open("r", encoding="utf-8") as f:
        entries = [json.loads(line) for line in f if line.strip()]

    scores = []
    for entry in entries:
        scores.append(score_entry(entry))

    sys.exit(print_scores(scores))


if __name__ == "__main__":
    main()
