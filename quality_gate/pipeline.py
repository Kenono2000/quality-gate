"""Multi-language quality control pipeline and proof attestation."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shutil
import subprocess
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
]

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
        if any(norm.startswith(prefix) for prefix in self.allowed_prefixes):
            return None
        return Finding(
            rule_id="SCOPE-001",
            severity=Severity.BLOCKING,
            path=path,
            message=f"Path '{path}' is outside allowed prefixes: {self.allowed_prefixes}",
        )


def _check_universal(path: str, content: str) -> List[Finding]:
    findings: List[Finding] = []
    if CONFLICT_RE.search(content):
        findings.append(
            Finding(
                rule_id="GIT-001",
                severity=Severity.BLOCKING,
                path=path,
                message="Unresolved git merge conflict marker detected.",
            )
        )
    for rule_id, pattern, msg in SECRET_PATTERNS:
        match = pattern.search(content)
        if match:
            line = content[: match.start()].count("\n") + 1
            findings.append(
                Finding(rule_id=rule_id, severity=Severity.BLOCKING, path=path, message=msg, line=line)
            )
    return findings


def _check_python_ast(path: str, content: str) -> List[Finding]:
    try:
        ast.parse(content, filename=path)
    except SyntaxError as exc:
        return [
            Finding(
                rule_id="PY-SYNTAX",
                severity=Severity.BLOCKING,
                path=path,
                line=exc.lineno or 1,
                message=f"Python syntax error: {exc.msg}",
            )
        ]
    return []


def _check_js_ts(path: str, content: str) -> List[Finding]:
    findings: List[Finding] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        if "eval(" in line and not line.strip().startswith("//"):
            findings.append(
                Finding(
                    rule_id="JS-001",
                    severity=Severity.BLOCKING,
                    path=path,
                    line=idx,
                    message="Avoid eval() in JavaScript/TypeScript.",
                )
            )
    return findings


def run_ruff(paths: List[str]) -> List[Finding]:
    if not paths or shutil.which("ruff") is None:
        return []
    has_config = any(Path(name).exists() for name in ("pyproject.toml", "ruff.toml", ".ruff.toml"))
    cmd = ["ruff", "check", "--output-format", "json"]
    if not has_config:
        cmd.extend(["--select", "E,W,F,I,B,S"])
    cmd.extend(paths)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    if not proc.stdout.strip():
        return []
    try:
        items = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    findings: List[Finding] = []
    for item in items:
        code = item.get("code", "RUFF")
        loc = item.get("location", {})
        findings.append(
            Finding(
                rule_id=f"RUFF-{code}",
                severity=Severity.BLOCKING,
                path=item.get("filename", "<unknown>"),
                line=loc.get("row", 1),
                message=item.get("message", "Ruff violation"),
            )
        )
    return findings


def run_dart_analyze(paths: List[str]) -> List[Finding]:
    if not paths or shutil.which("dart") is None:
        return []
    proc = subprocess.run(["dart", "analyze", *paths], capture_output=True, text=True, check=False)  # noqa: S603
    if proc.returncode == 0:
        return []
    return [
        Finding(
            rule_id="DART-ANALYZE",
            severity=Severity.BLOCKING,
            path=paths[0],
            message=proc.stdout.strip() or proc.stderr.strip() or "dart analyze failed.",
        )
    ]


class QualityControlPipeline:
    """Evaluates files across Python, TypeScript/JS, Dart, and generic files."""

    def __init__(self, scope_guard: ScopeGuard | None = None, use_ruff: bool = True) -> None:
        self.scope_guard = scope_guard or ScopeGuard()
        self.use_ruff = use_ruff

    def evaluate_files(self, files: Dict[str, str]) -> QualityReport:
        findings: List[Finding] = []
        langs_seen: set[str] = set()
        py_paths: List[str] = []
        dart_paths: List[str] = []

        for path, content in files.items():
            scope_finding = self.scope_guard.check(path)
            if scope_finding:
                findings.append(scope_finding)

            findings.extend(_check_universal(path, content))
            lang = detect_language(path)
            langs_seen.add(lang)

            if lang == "python":
                py_paths.append(path)
                findings.extend(_check_python_ast(path, content))
            elif lang in ("typescript", "javascript"):
                findings.extend(_check_js_ts(path, content))
            elif lang == "dart":
                dart_paths.append(path)

        if self.use_ruff and py_paths:
            findings.extend(run_ruff(py_paths))
        if dart_paths:
            findings.extend(run_dart_analyze(dart_paths))

        blocking = sum(1 for f in findings if f.severity == Severity.BLOCKING)
        warning = sum(1 for f in findings if f.severity == Severity.WARNING)
        return QualityReport(
            passed=blocking == 0,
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
