"""Multi-language quality control pipeline and proof attestation."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Dict, List, Sequence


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

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "blocking_count": self.blocking_count,
            "warning_count": self.warning_count,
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
                            "version": "0.1.0",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
        return {
            "passed": self.passed,
            "blocking_count": self.blocking_count,
            "warning_count": self.warning_count,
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


@dataclass
class QualityProofAttestation:
    timestamp_utc: str
    files_hash: str
    file_count: int
    languages: List[str]
    passed: bool
    blocking_count: int
    warning_count: int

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


def _check_universal(path: str, content: str) -> List[Finding]:
    findings: List[Finding] = []
    conflict_match = CONFLICT_RE.search(content)
    if conflict_match:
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
    lines = content.splitlines()
    for rule_id, pattern, msg in SECRET_PATTERNS:
        match = pattern.search(content)
        if match:
            line = content[: match.start()].count("\n") + 1
            if 1 <= line <= len(lines) and ALLOW_INLINE_RE.search(lines[line - 1]):
                print(f"[quality-gate] rule={rule_id} event=allow_inline path={path} line={line} -> {msg}", file=sys.stderr)
                continue
            finding = Finding(rule_id=rule_id, severity=Severity.BLOCKING, path=path, message=msg, line=line)
            findings.append(finding)
            print(f"[quality-gate] rule={rule_id} event=finding severity=blocking path={path} line={line} -> {msg}", file=sys.stderr)
    return findings


def _check_python_ast(path: str, content: str) -> List[Finding]:
    try:
        ast.parse(content, filename=path)
    except SyntaxError as exc:
        finding = Finding(
            rule_id="PY-SYNTAX",
            severity=Severity.BLOCKING,
            path=path,
            line=exc.lineno or 1,
            message=f"Python syntax error: {exc.msg}",
        )
        print(f"[quality-gate] rule=PY-SYNTAX event=finding severity=blocking path={path} line={exc.lineno or 1} -> Python syntax error: {exc.msg}", file=sys.stderr)
        return [finding]
    print(f"[quality-gate] rule=PY-SYNTAX event=pass path={path} -> No Python syntax errors.", file=sys.stderr)
    return []


def _check_js_ts(path: str, content: str) -> List[Finding]:
    findings: List[Finding] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        if "eval(" in line and not line.strip().startswith("//"):
            finding = Finding(
                rule_id="JS-001",
                severity=Severity.BLOCKING,
                path=path,
                line=idx,
                message="Avoid eval() in JavaScript/TypeScript.",
            )
            findings.append(finding)
            print(f"[quality-gate] rule=JS-001 event=finding severity=blocking path={path} line={idx} -> Avoid eval() in JavaScript/TypeScript.", file=sys.stderr)
    if not findings:
        print(f"[quality-gate] rule=JS-001 event=pass path={path} -> No eval() usage detected.", file=sys.stderr)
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


class QualityControlPipeline:
    """Evaluates files across Python, TypeScript/JS, Dart, and generic files."""

    def __init__(self, scope_guard: ScopeGuard | None = None, use_ruff: bool = True) -> None:
        self.scope_guard = scope_guard or ScopeGuard()
        self.use_ruff = use_ruff

    def evaluate_files(self, files: Dict[str, str]) -> QualityReport:
        print(f"[quality-gate] event=evaluate_start file_count={len(files)}", file=sys.stderr)
        findings: List[Finding] = []
        langs_seen: set[str] = set()
        py_paths: List[str] = []
        dart_paths: List[str] = []

        for path, content in files.items():
            print(f"[quality-gate] event=file_start path={path} lang={detect_language(path)}", file=sys.stderr)
            scope_finding = self.scope_guard.check(path)
            if scope_finding:
                findings.append(scope_finding)
                print(f"[quality-gate] rule=SCOPE-001 event=finding severity=blocking path={path} -> Path '{path}' is outside allowed prefixes: {self.scope_guard.allowed_prefixes}", file=sys.stderr)
            else:
                print(f"[quality-gate] rule=SCOPE-001 event=pass path={path}", file=sys.stderr)

            findings.extend(_check_universal(path, content))
            lang = detect_language(path)
            langs_seen.add(lang)
            print(f"[quality-gate] event=language path={path} lang={lang}", file=sys.stderr)

            if lang == "python":
                py_paths.append(path)
                findings.extend(_check_python_ast(path, content))
            elif lang in ("typescript", "javascript"):
                findings.extend(_check_js_ts(path, content))
            elif lang == "dart":
                dart_paths.append(path)

        if self.use_ruff and py_paths:
            findings.extend(run_ruff(py_paths))
        elif self.use_ruff and not py_paths:
            print("[quality-gate] tool=ruff event=skipped -> no Python files.", file=sys.stderr)
        if dart_paths:
            findings.extend(run_dart_analyze(dart_paths))
        elif not dart_paths:
            print("[quality-gate] tool=dart event=skipped -> no Dart files.", file=sys.stderr)

        blocking = sum(1 for f in findings if f.severity == Severity.BLOCKING)
        warning = sum(1 for f in findings if f.severity == Severity.WARNING)
        passed = blocking == 0
        print(f"[quality-gate] event=evaluate_end blocking={blocking} warning={warning} passed={passed} languages={','.join(sorted(langs_seen))}", file=sys.stderr)
        return QualityReport(
            passed=passed,
            findings=findings,
            blocking_count=blocking,
            warning_count=warning,
            languages=sorted(langs_seen),
        )


def build_attestation(files: Dict[str, str], report: QualityReport) -> QualityProofAttestation:
    hasher = hashlib.sha256()
    for path in sorted(files):
        hasher.update(path.encode("utf-8"))
        hasher.update(files[path].encode("utf-8", errors="replace"))
    return QualityProofAttestation(
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        files_hash=hasher.hexdigest(),
        file_count=len(files),
        languages=report.languages,
        passed=report.passed,
        blocking_count=report.blocking_count,
        warning_count=report.warning_count,
    )
