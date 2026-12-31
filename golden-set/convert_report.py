#!/usr/bin/env python3
"""Convert golden_set_report.json to golden_results.jsonl format for scoring."""

import json
from pathlib import Path

# Load the original golden set to get required_facts, forbidden, category, etc.
golden_set_path = Path("golden_set.jsonl")
report_path = Path("golden_set_report.json")
output_path = Path("golden-test-set/golden_results.jsonl")

# Load golden set entries
golden_entries = []
with golden_set_path.open("r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line and not line.startswith("#"):
            golden_entries.append(json.loads(line))

# Load the report
with report_path.open("r", encoding="utf-8") as f:
    report = json.load(f)

results = report["results"]

# Create output directory
output_path.parent.mkdir(parents=True, exist_ok=True)

# Match results to golden entries by question
with output_path.open("w", encoding="utf-8") as f:
    for result in results:
        question = result["question"]
        # Find matching golden entry
        golden_entry = next((g for g in golden_entries if g["query"] == question), None)
        
        if golden_entry:
            # Convert to expected format
            converted = {
                "query": question,
                "category": golden_entry.get("category", ""),
                "pipeline_answer": result.get("answer", "") or "",
                "required_facts": golden_entry.get("required_facts", []),
                "forbidden": golden_entry.get("forbidden", []),
                "acceptable_refusals": golden_entry.get("acceptable_refusals", False),
                "sensitive": golden_entry.get("sensitive", False),
                "status": result.get("status"),
                "elapsed_ms": result.get("elapsed_ms"),
                "citations": result.get("citations", []),
            }
            f.write(json.dumps(converted) + "\n")
        else:
            print(f"Warning: No golden entry found for question: {question}")

print(f"Converted {len(results)} results to {output_path}")
