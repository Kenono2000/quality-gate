"""Tests for centralized multi-language quality_gate."""

from __future__ import annotations

import json
from pathlib import Path

from quality_gate.cli import main
from quality_gate.pipeline import QualityControlPipeline, ScopeGuard


def test_python_and_js_pass():
    pipeline = QualityControlPipeline(use_ruff=False)
    report = pipeline.evaluate_files(
        {
            "app/main.py": "def hello() -> str:\n    return 'world'\n",
            "web/index.ts": "export const greet = (name: string): string => `hi ${name}`;\n",
        }
    )
    assert report.passed is True
    assert report.blocking_count == 0
    assert report.languages == ["python", "typescript"]


def test_blocks_secrets_and_conflicts():
    pipeline = QualityControlPipeline(use_ruff=False)
    report = pipeline.evaluate_files(
        {
            "config.ts": "const key = 'AKIA1234567890ABCDEF';\n",
            "README.md": "<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> main\n",
        }
    )
    assert report.passed is False
    rule_ids = {f.rule_id for f in report.findings}
    assert "SEC-001" in rule_ids
    assert "GIT-001" in rule_ids


def test_blocks_js_eval():
    pipeline = QualityControlPipeline(use_ruff=False)
    report = pipeline.evaluate_files({"app.js": "const x = eval('1+1');\n"})
    assert report.passed is False
    assert any(f.rule_id == "JS-001" for f in report.findings)


def test_scope_guard():
    pipeline = QualityControlPipeline(scope_guard=ScopeGuard(["src/"]), use_ruff=False)
    report = pipeline.evaluate_files({"docs/secret.md": "hello"})
    assert report.passed is False
    assert report.findings[0].rule_id == "SCOPE-001"


def test_cli_prove(tmp_path: Path):
    sample = tmp_path / "ok.py"
    sample.write_text("x = 1\n", encoding="utf-8")
    proof = tmp_path / "proof.json"
    rc = main([str(sample), "--no-ruff", "--prove", str(proof)])
    assert rc == 0
    data = json.loads(proof.read_text(encoding="utf-8"))
    assert data["passed"] is True
    assert data["file_count"] == 1
