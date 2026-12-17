"""Tests for Factory.ai AMM repository maturity evaluator."""

from __future__ import annotations

import json
from pathlib import Path

from quality_gate import AutonomyMaturityEvaluator, FactoryReadinessReport
from quality_gate.cli import main


def _scaffold_agent_ready_repo(root: Path) -> None:
    (root / "README.md").write_text("# Demo\n", encoding="utf-8")
    (root / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (root / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    (root / "THREAT_MODEL.md").write_text(
        "# Threat model\n\nSTRIDE analysis for the demo service.\n", encoding="utf-8"
    )
    (root / "pyproject.toml").write_text(
        "[project]\nname='demo'\n\n[tool.ruff]\nline-length = 100\n\n"
        "[tool.ruff.format]\nquote-style = 'double'\n\n[tool.mypy]\nstrict = true\n",
        encoding="utf-8",
    )
    (root / "uv.lock").write_text("", encoding="utf-8")
    (root / "Dockerfile").write_text("FROM python:3.12\nUSER appuser\n", encoding="utf-8")
    (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    (root / ".pre-commit-hooks.yaml").write_text(
        "- id: quality-gate\n  entry: quality-gate --staged\n", encoding="utf-8"
    )
    (root / ".devcontainer").mkdir()
    (root / ".devcontainer" / "devcontainer.json").write_text("{}", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_demo.py").write_text(
        "def test_ok():\n    assert True\n", encoding="utf-8"
    )
    (root / "quality_gate").mkdir()
    (root / "quality_gate" / "audit.py").write_text(
        "TRACEPARENT = 'traceparent'\n", encoding="utf-8"
    )
    (root / "quality_gate" / "guardrails.py").write_text(
        "GUARDRAILS = True\n", encoding="utf-8"
    )


def test_autonomy_maturity_evaluator_scores_repo(tmp_path: Path) -> None:
    _scaffold_agent_ready_repo(tmp_path)

    report = AutonomyMaturityEvaluator.evaluate_repository(tmp_path)
    assert isinstance(report, FactoryReadinessReport)
    assert report.is_agent_ready is True
    assert report.total_score >= 36
    assert report.total_score <= 100
    assert report.signals["readme_present"] is True
    assert report.signals["type_checker_active"] is True
    assert report.signals["low_security_exposure"] is True


def test_maturity_signals_are_measured_not_hardcoded(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")

    report = AutonomyMaturityEvaluator.evaluate_repository(tmp_path)
    assert report.is_agent_ready is False
    assert report.signals["type_checker_active"] is False
    assert report.signals["formatter_standardized"] is False
    assert report.signals["sandbox_isolation"] is False
    assert report.signals["secret_scanning"] is False
    assert report.signals["stride_threat_modeling"] is False


def test_cli_maturity_flag_outputs_json(tmp_path: Path, capsys) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    code = main(["--maturity", str(tmp_path)])
    assert code == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["is_agent_ready"] is False
    assert "maturity_level" in payload
    assert "total_score" in payload


def test_cli_maturity_ready_repo_exits_zero(tmp_path: Path, capsys) -> None:
    _scaffold_agent_ready_repo(tmp_path)
    code = main(["--maturity", str(tmp_path)])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["is_agent_ready"] is True
