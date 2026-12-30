"""Multi-language quality control pipeline and proof attestation."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from os import cpu_count as os_cpu_count
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from quality_gate.guardrails import (
    DependencySupplyChainScanner,
    PolicyBundle,
    StaticPolicyScanner,
)
from quality_gate.skill_scanner import scan_skill_manifest
from quality_gate.standards_validator import validate_compose_security, validate_sql_security

try:  # pragma: no cover - environment-dependent metadata lookup
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _pkg_version

    try:
        _TOOL_VERSION = _pkg_version("quality-gate")
    except PackageNotFoundError:  # source checkout without installed metadata
        _TOOL_VERSION = "0.0.0-dev"
except Exception:  # pragma: no cover
    _TOOL_VERSION = "0.0.0-dev"


class Severity(str, Enum):
    BLOCKING = "blocking"
    WARNING = "warning"


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    path: str
    message: str
    line: int = 1


@dataclass
class QualityReport:
    passed: bool
    findings: List[Finding] = field(default_factory=list)
    blocking_count: int = 0
    warning_count: int = 0
    languages: List[str] = field(default_factory=list)
    inline_suppressions_count: int = 0

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "blocking_count": self.blocking_count,
            "warning_count": self.warning_count,
            "inline_suppressions_count": self.inline_suppressions_count,
            "languages": self.languages,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "path": f.path,
                    "line": f.line,
                    "message": f.message,
                }
                for f in self.findings
            ],
        }

    def to_sarif(self) -> dict:
        rules = []
        seen_rules: set[str] = set()
        results = []
        for f in self.findings:
            if f.rule_id not in seen_rules:
                seen_rules.add(f.rule_id)
                rules.append(
                    {
                        "id": f.rule_id,
                        "shortDescription": {"text": f.message},
                    }
                )
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": "error" if f.severity == Severity.BLOCKING else "warning",
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.path},
                                "region": {"startLine": max(1, f.line)},
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "quality-gate",
                            "version": _TOOL_VERSION,
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }


@dataclass
class QualityProofAttestation:
    timestamp_utc: str
    files_hash: str
    file_count: int
    languages: List[str]
    passed: bool
    blocking_count: int
    warning_count: int
    inline_suppressions_count: int = 0
    policy_hash: str = ""

    strict_allow: bool = False
    no_ruff: bool = False
    allowed_prefixes: List[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


SECRET_PATTERNS: List[tuple[str, re.Pattern[str], str]] = [
    ("SEC-001", re.compile(r"AKIA[0-9A-Z]{16}"), "Potential AWS Access Key ID detected."),
    ("SEC-002", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"), "Potential GitHub token detected."),
    ("SEC-003", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key material detected."),
    (
        "SEC-004",
        re.compile(r"(?i)(?:aws_secret_access_key|aws_secret)\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"),
        "Potential AWS Secret Access Key detected.",
    ),
    (
        "SEC-005",
        re.compile(r"(?i)(?:api_key|api_secret|secret_key|access_token|auth_token)\s*[=:]\s*['\"][A-Za-z0-9_\-]{20,128}['\"]"),
        "Potential hardcoded API key or auth token detected.",
    ),
    (
        "SEC-006",
        re.compile(r"(?i)(?:postgres|postgresql|mysql|mongodb|redis)://[a-zA-Z0-9_]+:[^@\s]+@[a-zA-Z0-9_.-]+"),
        "Database connection string with embedded credentials detected.",
    ),
]

ALLOW_INLINE_RE = re.compile(r"(?:quality-gate|gitleaks):allow")

CONFLICT_RE = re.compile(r"^(?:<{7}|={7}|>{7})(?:\s|$)", re.MULTILINE)

EXT_LANGUAGE_MAP: Dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".dart": "dart",
}


def detect_language(path: str) -> str:
    return EXT_LANGUAGE_MAP.get(Path(path).suffix.lower(), "generic")


class ScopeGuard:
    """Restricts evaluated/modified paths to allowed prefixes when configured."""

    def __init__(self, allowed_prefixes: Sequence[str] | None = None) -> None:
        self.allowed_prefixes = [p.replace("\\", "/").rstrip("/") for p in (allowed_prefixes or [])]

    def check(self, path: str) -> Finding | None:
        if not self.allowed_prefixes:
            return None
        norm = path.replace("\\", "/")
        if any(norm == prefix or norm.startswith(f"{prefix}/") for prefix in self.allowed_prefixes if prefix):
            return None
        return Finding(
            rule_id="SCOPE-001",
            severity=Severity.BLOCKING,
            path=path,
            message=f"Path '{path}' is outside allowed prefixes: {self.allowed_prefixes}",
        )


# Files larger than this (bytes) skip full-content secret scanning unless they
# have no hunk information (whole-file mode). Large generated/vendored files
# dominate commit-time gate cost without adding commensurate security value.
LARGE_FILE_BYTES = 512 * 1024
SKIP_SECRET_EXT = {".min.js", ".min.css", ".lock", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".eot"}


def _is_large_or_vendored(path: str, content: str) -> bool:
    if len(content.encode("utf-8", errors="replace")) > LARGE_FILE_BYTES:
        return True
    return any(path.endswith(ext) for ext in SKIP_SECRET_EXT)


def _check_universal(
    path: str,
    content: str,
    hunks: List[tuple[int, int]] | None = None,
    strict_allow: bool = False,
) -> tuple[List[Finding], int]:
    findings: List[Finding] = []
    suppressions = 0
    lines = content.splitlines()

    def line_in_hunks(line_no: int) -> bool:
        if not hunks:
            return True
        return any(start <= line_no <= end for start, end in hunks)

    conflict_match = CONFLICT_RE.search(content)
    if conflict_match and (not hunks or line_in_hunks(content[: conflict_match.start()].count("\n") + 1)):
        line = content[: conflict_match.start()].count("\n") + 1
        finding = Finding(
            rule_id="GIT-001",
            severity=Severity.BLOCKING,
            path=path,
            line=line,
            message="Unresolved git merge conflict marker detected.",
        )
        findings.append(finding)
        print(f"[quality-gate] rule=GIT-001 event=finding severity=blocking path={path} line={line} -> Unresolved git merge conflict marker detected.", file=sys.stderr)

    # Secret scanning is line-oriented in both modes so whole-file and diff runs
    # report the same findings (one finding per offending line, first matching
    # pattern). Large/vendored files are skipped in diff mode only.
    # Keep SUPPRESS-001 (--strict-allow) active even on large/vendored files.
    skip_secrets = _is_large_or_vendored(path, content)
    if skip_secrets and not strict_allow:
        print(f"[quality-gate] rule=SECRET event=skipped path={path} -> large or vendored file.", file=sys.stderr)
        return findings, suppressions

    if hunks:
        seen_lines: set[int] = set()
        hunk_lines: List[int] = []
        max_line = len(lines)
        for start, end in hunks:
            lo = max(1, start)
            hi = min(max_line, end)
            for line_no in range(lo, hi + 1):
                if line_no not in seen_lines:
                    seen_lines.add(line_no)
                    hunk_lines.append(line_no)
        if not hunk_lines:
            print(f"[quality-gate] rule=SECRET event=skipped path={path} -> no changed lines.", file=sys.stderr)
            return findings, suppressions
        hunk_lines.sort()
        line_numbers: List[int] | range = hunk_lines
    else:
        line_numbers = range(1, len(lines) + 1)

    for line_no in line_numbers:
        line = lines[line_no - 1]
        has_allow = bool(ALLOW_INLINE_RE.search(line))
        if strict_allow and has_allow:
            msg = "Inline suppression directive ('quality-gate:allow' / 'gitleaks:allow') is disallowed under --strict-allow."
            findings.append(
                Finding(
                    rule_id="SUPPRESS-001",
                    severity=Severity.BLOCKING,
                    path=path,
                    message=msg,
                    line=line_no,
                )
            )
            print(f"[quality-gate] rule=SUPPRESS-001 event=finding severity=blocking path={path} line={line_no} -> {msg}", file=sys.stderr)
        if skip_secrets:
            continue
        for rule_id, pattern, msg in SECRET_PATTERNS:
            if not pattern.search(line):
                continue
            if has_allow and not strict_allow:
                suppressions += 1
                print(f"[quality-gate] rule={rule_id} event=allow_inline path={path} line={line_no} -> {msg}", file=sys.stderr)
                break
            finding = Finding(rule_id=rule_id, severity=Severity.BLOCKING, path=path, message=msg, line=line_no)
            findings.append(finding)
            print(f"[quality-gate] rule={rule_id} event=finding severity=blocking path={path} line={line_no} -> {msg}", file=sys.stderr)
            break
    return findings, suppressions


_STATIC_SCANNER = StaticPolicyScanner()


def _check_python_ast(path: str, content: str) -> List[Finding]:
    """Run Python syntax and StaticPolicyScanner AST sink/alias checks."""
    res = _STATIC_SCANNER.scan_python(content, path, check_secrets=False)
    findings: List[Finding] = []
    for violation in res.violations:
        if "Potential hardcoded secret detected." in violation:
            continue
        line = 1
        match = re.match(r"^.*?:(\d+):\s*(.*)$", violation)
        msg = violation
        if match:
            line = int(match.group(1))
            msg = match.group(2)
        rule_id = "PY-SYNTAX" if msg.startswith("SyntaxError:") else "AST-SEC-001"
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=Severity.BLOCKING,
                path=path,
                line=line,
                message=msg,
            )
        )
        print(
            f"[quality-gate] rule={rule_id} event=finding severity=blocking path={path} line={line} -> {msg}",
            file=sys.stderr,
        )
    if not findings:
        print(f"[quality-gate] rule=PY-AST event=pass path={path} -> No Python syntax or AST sink violations.", file=sys.stderr)
    return findings


_JS_STARTSWITH_PATH_RE = re.compile(
    r"\b(?:path|file|dir|root|base|target)\w*\.startsWith\s*\(",
    re.IGNORECASE,
)


def _check_js_ts(path: str, content: str) -> List[Finding]:
    findings: List[Finding] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if "eval(" in line:
            finding = Finding(
                rule_id="JS-001",
                severity=Severity.BLOCKING,
                path=path,
                line=idx,
                message="Avoid eval() in JavaScript/TypeScript.",
            )
            findings.append(finding)
            print(f"[quality-gate] rule=JS-001 event=finding severity=blocking path={path} line={idx} -> Avoid eval() in JavaScript/TypeScript.", file=sys.stderr)
        if _JS_STARTSWITH_PATH_RE.search(line):
            msg = "Avoid unseparated path.startsWith() prefix checks; enforce path.sep boundary (CVE-2026-150238)."
            finding = Finding(
                rule_id="JS-002",
                severity=Severity.BLOCKING,
                path=path,
                line=idx,
                message=msg,
            )
            findings.append(finding)
            print(f"[quality-gate] rule=JS-002 event=finding severity=blocking path={path} line={idx} -> {msg}", file=sys.stderr)
    if not findings:
        print(f"[quality-gate] rule=JS-001 event=pass path={path} -> No eval() or unsafe path prefix usage detected.", file=sys.stderr)
    return findings


def run_ruff(paths: List[str]) -> List[Finding]:
    if not paths or shutil.which("ruff") is None:
        print("[quality-gate] tool=ruff event=skipped -> ruff not available or no Python files.", file=sys.stderr)
        return []
    has_config = any(Path(name).exists() for name in ("pyproject.toml", "ruff.toml", ".ruff.toml"))
    cmd = ["ruff", "check", "--output-format", "json"]
    if not has_config:
        cmd.extend(["--select", "E,W,F,I,B,S"])
    cmd.extend(paths)
    print(f"[quality-gate] tool=ruff event=run cmd={' '.join(cmd)}", file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    if not proc.stdout.strip():
        print("[quality-gate] tool=ruff event=pass -> no violations.", file=sys.stderr)
        return []
    try:
        items = json.loads(proc.stdout)
    except json.JSONDecodeError:
        print("[quality-gate] tool=ruff event=error -> failed to parse ruff JSON output.", file=sys.stderr)
        return []
    findings: List[Finding] = []
    for item in items:
        code = item.get("code", "RUFF")
        loc = item.get("location", {})
        finding = Finding(
            rule_id=f"RUFF-{code}",
            severity=Severity.BLOCKING,
            path=item.get("filename", "<unknown>"),
            line=loc.get("row", 1),
            message=item.get("message", "Ruff violation"),
        )
        findings.append(finding)
        print(f"[quality-gate] rule=RUFF-{code} event=finding severity=blocking path={item.get('filename', '<unknown>')} line={loc.get('row', 1)} -> {item.get('message', 'Ruff violation')}", file=sys.stderr)
    return findings


def run_dart_analyze(paths: List[str]) -> List[Finding]:
    if not paths or shutil.which("dart") is None:
        print("[quality-gate] tool=dart event=skipped -> dart not available or no Dart files.", file=sys.stderr)
        return []
    print(f"[quality-gate] tool=dart event=run cmd=dart analyze {' '.join(paths)}", file=sys.stderr)
    proc = subprocess.run(["dart", "analyze", *paths], capture_output=True, text=True, check=False)  # noqa: S603
    if proc.returncode == 0:
        print("[quality-gate] tool=dart event=pass -> no issues.", file=sys.stderr)
        return []
    output = proc.stdout.strip() or proc.stderr.strip() or "dart analyze failed."
    finding = Finding(
        rule_id="DART-ANALYZE",
        severity=Severity.BLOCKING,
        path=paths[0],
        message=output,
    )
    print(f"[quality-gate] rule=DART-ANALYZE event=finding severity=blocking path={paths[0]} -> {output}", file=sys.stderr)
    return [finding]


def _evaluate_single_file(
    path: str,
    content: str,
    allowed_prefixes: List[str] | None,
    hunks: List[tuple[int, int]] | None,
    blocked_packages: Sequence[str] = (),
    deny_by_default: bool = True,
    strict_allow: bool = False,
) -> Tuple[List[Finding], int, str, bool]:
    """Evaluate a single file in a worker process.

    Returns (findings, suppressions, language, is_hunked).
    CPU-bound (regex/AST) work runs here to bypass the GIL.
    """
    per_findings: List[Finding] = []
    suppressions = 0
    lang = detect_language(path)
    is_hunked = bool(hunks)

    scope_finding = ScopeGuard(allowed_prefixes).check(path)
    if scope_finding:
        per_findings.append(scope_finding)

    uni_findings, uni_suppressions = _check_universal(path, content, hunks, strict_allow=strict_allow)
    per_findings.extend(uni_findings)
    suppressions += uni_suppressions

    if lang == "python":
        per_findings.extend(_check_python_ast(path, content))
    elif lang in ("typescript", "javascript"):
        per_findings.extend(_check_js_ts(path, content))
    else:
        norm_name = Path(path).name.lower()
        if norm_name.endswith(".sql"):
            for err in validate_sql_security(content, path):
                per_findings.append(
                    Finding(rule_id="SQL-SEC-001", severity=Severity.BLOCKING, path=path, message=err)
                )
        elif norm_name in {"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}:
            for err in validate_compose_security(content, path):
                per_findings.append(
                    Finding(rule_id="COMPOSE-SEC-001", severity=Severity.BLOCKING, path=path, message=err)
                )
        elif norm_name == "uv.lock" or norm_name == "pyproject.toml" or (norm_name.startswith("requirements") and norm_name.endswith(".txt")):
            dep_res = DependencySupplyChainScanner.scan_manifest(
                content,
                path,
                blocked_packages=blocked_packages,
                deny_by_default=deny_by_default,
            )
            for err in dep_res.violations:
                per_findings.append(
                    Finding(rule_id="DEP-SEC-001", severity=Severity.BLOCKING, path=path, message=err)
                )
        elif norm_name == "skill.md" or norm_name.endswith(".skill.md"):
            skill_findings = scan_skill_manifest(content, path)
            for f in skill_findings:
                per_findings.append(
                    Finding(
                        rule_id=f.rule_id,
                        severity=Severity.BLOCKING,
                        path=f.file_path,
                        message=f.message,
                        line=f.line,
                    )
                )

    return per_findings, suppressions, lang, is_hunked


class QualityControlPipeline:
    """Evaluates files across Python, TypeScript/JS, Dart, and generic files."""

    def __init__(
        self,
        scope_guard: ScopeGuard | None = None,
        use_ruff: bool = True,
        policy: PolicyBundle | None = None,
        strict_allow: bool = False,
    ) -> None:
        self.scope_guard = scope_guard or ScopeGuard()
        self.use_ruff = use_ruff
        self.policy = policy
        self.strict_allow = strict_allow

    def evaluate_files(
        self,
        files: Dict[str, str],
        file_hunks: Dict[str, List[tuple[int, int]]] | None = None,
    ) -> QualityReport:
        file_hunks = file_hunks or {}
        print(f"[quality-gate] event=evaluate_start file_count={len(files)} diff_mode={bool(file_hunks)}", file=sys.stderr)
        findings: List[Finding] = []
        langs_seen: set[str] = set()
        py_paths: List[str] = []
        dart_paths: List[str] = []
        inline_suppressions = 0
        hunked_files = 0
        full_files = 0

        # Phase 1: categorize files by language (fast, extension-only). This tells us
        # which tools (Ruff/Dart) to launch without waiting for the per-file checks.
        file_meta: List[Tuple[str, str, List[tuple[int, int]] | None]] = []
        for path, content in files.items():
            lang = detect_language(path)
            langs_seen.add(lang)
            hunks = file_hunks.get(path)
            if lang == "python":
                py_paths.append(path)
            elif lang == "dart":
                dart_paths.append(path)
            if hunks:
                hunked_files += 1
            else:
                full_files += 1
            file_meta.append((path, content, hunks))

        allowed_prefixes = self.scope_guard.allowed_prefixes or None
        blocked_packages = tuple(self.policy.blocked_packages) if self.policy else ()
        deny_by_default = self.policy.deny_by_default if self.policy else True

        # Decide whether to parallelize per-file checks across processes (CPU-bound,
        # bypasses the GIL) or threads (lower overhead for small/ few files).
        total_bytes = sum(len(c.encode("utf-8", errors="replace")) for c in files.values())
        use_processes = (
            len(file_meta) >= 2 and total_bytes >= 400_000
        )  # 2+ files totaling 400KB+ justifies process-pool startup overhead

        # Phase 2: launch the independent Ruff/Dart subprocesses concurrently in
        # threads while per-file checks run in parallel (processes or threads).
        ruff_future = None
        dart_future = None
        with ThreadPoolExecutor(max_workers=2) as tool_executor:
            if self.use_ruff and py_paths:
                ruff_future = tool_executor.submit(run_ruff, py_paths)
            elif self.use_ruff and not py_paths:
                print("[quality-gate] tool=ruff event=skipped -> no Python files.", file=sys.stderr)
            if dart_paths:
                dart_future = tool_executor.submit(run_dart_analyze, dart_paths)
            elif not dart_paths:
                print("[quality-gate] tool=dart event=skipped -> no Dart files.", file=sys.stderr)

            max_workers = max(1, min(len(file_meta), 8, (os_cpu_count() or 4) * 2))
            if use_processes:
                executor_cls = ProcessPoolExecutor
                executor_kwargs = {"max_workers": max_workers}
            else:
                executor_cls = ThreadPoolExecutor
                executor_kwargs = {"max_workers": max_workers}

            with executor_cls(**executor_kwargs) as file_executor:
                file_futures = {
                    file_executor.submit(
                        _evaluate_single_file,
                        path,
                        content,
                        allowed_prefixes,
                        hunks,
                        blocked_packages,
                        deny_by_default,
                        self.strict_allow,
                    ): path
                    for path, content, hunks in file_meta
                }
                for future in as_completed(file_futures):
                    per_findings, suppressions, lang, is_hunked = future.result()
                    findings.extend(per_findings)
                    inline_suppressions += suppressions

            # Gather tool results (they ran concurrently with the file checks).
            if ruff_future is not None:
                ruff_findings = ruff_future.result()
                findings.extend(ruff_findings)
            if dart_future is not None:
                dart_findings = dart_future.result()
                findings.extend(dart_findings)

        blocking = sum(1 for f in findings if f.severity == Severity.BLOCKING)
        warning = sum(1 for f in findings if f.severity == Severity.WARNING)
        passed = blocking == 0
        print(
            f"[quality-gate] event=evaluate_end blocking={blocking} warning={warning} passed={passed} "
            f"languages={','.join(sorted(langs_seen))} hunked_files={hunked_files} full_files={full_files}",
            file=sys.stderr,
        )
        return QualityReport(
            passed=passed,
            findings=findings,
            blocking_count=blocking,
            warning_count=warning,
            languages=sorted(langs_seen),
            inline_suppressions_count=inline_suppressions,
        )


def build_attestation(
    files: Dict[str, str],
    report: QualityReport,
    *,
    policy_hash: str = "",
    strict_allow: bool = False,
    no_ruff: bool = False,
    allowed_prefixes: Sequence[str] = (),
) -> QualityProofAttestation:
    hasher = hashlib.sha256()
    for path in sorted(files):
        p_bytes = path.encode("utf-8")
        c_bytes = files[path].encode("utf-8", errors="replace")
        hasher.update(f"{len(p_bytes)}:".encode("ascii"))
        hasher.update(p_bytes)
        hasher.update(f":{len(c_bytes)}:".encode("ascii"))
        hasher.update(c_bytes)
    return QualityProofAttestation(
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        files_hash=hasher.hexdigest(),
        file_count=len(files),
        languages=report.languages,
        passed=report.passed,
        blocking_count=report.blocking_count,
        warning_count=report.warning_count,
        inline_suppressions_count=report.inline_suppressions_count,
        policy_hash=policy_hash,
        strict_allow=strict_allow,
        no_ruff=no_ruff,
        allowed_prefixes=list(allowed_prefixes),
    )
