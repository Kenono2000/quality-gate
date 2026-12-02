"""CLI entrypoint for the centralized multi-language quality gate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

from quality_gate.pipeline import (
    QualityControlPipeline,
    ScopeGuard,
    build_attestation,
)

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".dart_tool", "dist", "build"}


def collect_files(paths: List[str]) -> Dict[str, str]:
    collected: Dict[str, str] = {}
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            collected[p.as_posix()] = p.read_text(encoding="utf-8", errors="replace")
        elif p.is_dir():
            for child in p.rglob("*"):
                if any(part in SKIP_DIRS for part in child.parts) or not child.is_file():
                    continue
                collected[child.as_posix()] = child.read_text(encoding="utf-8", errors="replace")
    return collected


def git_changed_files(staged: bool = False, commit: str | None = None, diff_base: str | None = None) -> List[str]:
    if staged:
        cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"]
    elif diff_base:
        cmd = ["git", "diff", "--name-only", "--diff-filter=ACM", f"{diff_base}...HEAD"]
    elif commit:
        cmd = ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", commit]
    else:
        return []
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Centralized multi-language pre-commit & CI quality gate.")
    parser.add_argument("paths", nargs="*", help="Files or directories to inspect.")
    parser.add_argument("--staged", action="store_true", help="Inspect git staged changes.")
    parser.add_argument("--commit", default=None, help="Inspect files changed in a specific git commit.")
    parser.add_argument("--diff-base", default=None, help="Inspect files changed since base git ref.")
    parser.add_argument("--allow-prefix", action="append", default=[], help="Restrict edits to allowed path prefixes.")
    parser.add_argument("--no-ruff", action="store_true", help="Skip Ruff checks for Python files.")
    parser.add_argument("--prove", default=None, help="Write verifiable QualityProofAttestation JSON to this path.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON report.")
    args = parser.parse_args(argv)

    target_paths = list(args.paths)
    if args.staged or args.commit or args.diff_base:
        target_paths.extend(git_changed_files(staged=args.staged, commit=args.commit, diff_base=args.diff_base))

    if not target_paths:
        print("No target files specified or staged.")
        return 0

    files = collect_files(target_paths)
    pipeline = QualityControlPipeline(
        scope_guard=ScopeGuard(allowed_prefixes=args.allow_prefix or None),
        use_ruff=not args.no_ruff,
    )
    report = pipeline.evaluate_files(files)

    if args.prove:
        prove_path = Path(args.prove)
        prove_path.parent.mkdir(parents=True, exist_ok=True)
        prove_path.write_text(build_attestation(files, report).to_json(), encoding="utf-8")

    if args.sarif:
        print(json.dumps(report.to_sarif(), indent=2))
    elif args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASSED" if report.passed else "FAILED"
        print(
            f"[quality-gate] {status} | files={len(files)} | "
            f"langs={','.join(report.languages)} | "
            f"blocking={report.blocking_count} | warnings={report.warning_count}"
        )
        for f in report.findings:
            print(f"  - [{f.severity.value.upper()}] {f.rule_id} {f.path}:{f.line} -> {f.message}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
