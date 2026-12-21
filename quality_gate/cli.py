"""CLI entrypoint for the centralized multi-language quality gate."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

from quality_gate.ai_governance.pipeline import format_governance_report, run_governance_gate
from quality_gate.guardrails import PolicyBundle
from quality_gate.maturity import AutonomyMaturityEvaluator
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


def _git_cwd(path: str | None = None) -> str:
    """Return a working directory inside the git repo for running git commands.

    When ``path`` is given, uses its parent directory so git auto-discovers the
    repository root containing that file. Falls back to the current working
    directory otherwise.
    """
    if path:
        base = Path(path).resolve()
        if base.is_dir():
            return str(base)
        return str(base.parent)
    return os.getcwd()


def git_changed_files(staged: bool = False, commit: str | None = None, diff_base: str | None = None) -> List[str]:
    if staged:
        cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"]
    elif diff_base:
        cmd = ["git", "diff", "--name-only", "--diff-filter=ACM", f"{diff_base}...HEAD"]
    elif commit:
        cmd = ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", commit]
    else:
        return []
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=_git_cwd())  # noqa: S603
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def git_diff_hunks(path: str, staged: bool = False, commit: str | None = None, diff_base: str | None = None) -> List[tuple[int, int]]:
    """Return [(start_line, end_line)] changed hunk ranges for a file (1-based, inclusive).

    Uses ``git diff -U0`` so only the touched lines (with zero context) are
    reported, keeping inspection of large files proportional to the change.
    """
    if staged:
        cmd = ["git", "diff", "--cached", "-U0", "--", path]
    elif diff_base:
        cmd = ["git", "diff", "-U0", f"{diff_base}...HEAD", "--", path]
    elif commit:
        cmd = ["git", "diff-tree", "-r", "-t", "-U0", "--no-commit-id", commit, "--", path]
    else:
        return []
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=_git_cwd(path))  # noqa: S603
    hunks: List[tuple[int, int]] = []
    for line in proc.stdout.splitlines():
        # Unified diff hunk header: @@ -old_start,old_count +new_start,new_count @@
        if not line.startswith("@@"):
            continue
        try:
            header = line.split("@@", 2)[1]
            new_part = header.split("+", 1)[1].strip().split()[0]
        except (IndexError, ValueError):
            continue
        # new_part is like "5,3" or just "5"
        if "," in new_part:
            start_str, count_str = new_part.split(",", 1)
        else:
            start_str, count_str = new_part, "1"
        try:
            start = int(start_str)
            count = int(count_str)
        except ValueError:
            continue
        if start <= 0:
            start = 1
        if count <= 0:
            count = 1
        hunks.append((start, start + count - 1))
    return hunks


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Centralized multi-language pre-commit & CI quality gate.")
    parser.add_argument("paths", nargs="*", help="Files or directories to inspect.")
    parser.add_argument("--staged", action="store_true", help="Inspect git staged changes.")
    parser.add_argument("--commit", default=None, help="Inspect files changed in a specific git commit.")
    parser.add_argument("--diff-base", default=None, help="Inspect files changed since base git ref.")
    parser.add_argument("--allow-prefix", action="append", default=[], help="Restrict edits to allowed path prefixes.")
    parser.add_argument("--no-ruff", action="store_true", help="Skip Ruff checks for Python files.")
    parser.add_argument(
        "--strict-allow",
        action="store_true",
        help="Block inline suppression directives (quality-gate:allow / gitleaks:allow) in inspected lines.",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read proposed file content from stdin for pre-write agent patch validation.",
    )
    parser.add_argument(
        "--stdin-path",
        default=None,
        help="Virtual file path for --stdin mode (defaults to first positional path or 'stdin.py').",
    )
    parser.add_argument("--prove", default=None, help="Write verifiable QualityProofAttestation JSON to this path.")
    parser.add_argument("--policy", default=None, help="Path to a JSON PolicyBundle file to pin policy_hash.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    parser.add_argument(
        "--sarif",
        nargs="?",
        const="-",
        default=None,
        metavar="PATH",
        help="Emit SARIF 2.1.0 JSON to PATH ('-' or no value writes to stdout).",
    )
    parser.add_argument("--maturity", action="store_true", help="Evaluate Factory.ai AMM repository maturity.")
    parser.add_argument(
        "--ai-governance",
        action="store_true",
        help="Run NIST AI RMF / ISO 42001 / EU CRA governance gate on target paths.",
    )
    args = parser.parse_args(argv)

    if args.maturity:
        target = Path(args.paths[0]) if args.paths else Path(".")
        maturity_report = AutonomyMaturityEvaluator.evaluate_repository(target)
        print(json.dumps(maturity_report.model_dump(), indent=2))
        return 0 if maturity_report.is_agent_ready else 1

    if args.ai_governance:
        target = Path(args.paths[0]) if args.paths else Path(".")
        report = run_governance_gate(target)
        print(format_governance_report(report))
        return 0 if report["passed"] else 1

    policy = None
    policy_hash = ""
    if args.policy:
        try:
            policy = PolicyBundle.from_file(args.policy)
        except (OSError, ValueError) as exc:
            print(f"[quality-gate] error: invalid policy bundle: {exc}", file=sys.stderr)
            return 2
        policy_hash = policy.policy_hash

    target_paths = list(args.paths)
    file_hunks: Dict[str, List[tuple[int, int]]] = {}
    if args.stdin:
        virtual_path = args.stdin_path or (target_paths[0] if target_paths else "stdin.py")
        files = {virtual_path: sys.stdin.read()}
    else:
        if args.staged or args.commit or args.diff_base:
            target_paths.extend(git_changed_files(staged=args.staged, commit=args.commit, diff_base=args.diff_base))

        if not target_paths:
            print("No target files specified or staged.")
            return 0

        # Map each target file to its changed hunk ranges when operating on a git scope.
        # When no git scope is given, every file is inspected in full (empty hunk list).
        if args.staged or args.commit or args.diff_base:
            for path in target_paths:
                file_hunks[path] = git_diff_hunks(
                    path, staged=args.staged, commit=args.commit, diff_base=args.diff_base
                )

        files = collect_files(target_paths)

    pipeline = QualityControlPipeline(
        scope_guard=ScopeGuard(allowed_prefixes=args.allow_prefix or None),
        use_ruff=(not args.no_ruff) and (not args.stdin),
        policy=policy,
        strict_allow=args.strict_allow,
    )
    report = pipeline.evaluate_files(files, file_hunks=file_hunks)

    if args.prove:
        prove_path = Path(args.prove)
        prove_path.parent.mkdir(parents=True, exist_ok=True)
        prove_path.write_text(
            build_attestation(
                files,
                report,
                policy_hash=policy_hash,
                strict_allow=args.strict_allow,
                no_ruff=args.no_ruff,
                allowed_prefixes=args.allow_prefix or (),
            ).to_json(),
            encoding="utf-8",
        )

    if args.sarif is not None:
        sarif_json = json.dumps(report.to_sarif(), indent=2)
        if args.sarif == "-":
            print(sarif_json)
        else:
            sarif_path = Path(args.sarif)
            sarif_path.parent.mkdir(parents=True, exist_ok=True)
            sarif_path.write_text(sarif_json, encoding="utf-8")
            print(f"[quality-gate] SARIF written to {sarif_path}")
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
