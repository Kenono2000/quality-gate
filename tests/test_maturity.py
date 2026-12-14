"""Tests for Factory.ai AMM repository maturity evaluator."""

from __future__ import annotations

import json
from pathlib import Path

from quality_gate import AutonomyMaturityEvaluator, FactoryReadinessReport
from quality_gate.cli import main


def test_autonomy_maturity_evaluator_scores_repo(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    (tmp_path / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_demo.py").write_text("def test_ok(): assert True\n", encoding="utf-8")

    report = AutonomyMaturityEvaluator.evaluate_repository(tmp_path)
    assert isinstance(report, FactoryReadinessReport)
    assert report.is_agent_ready is True
    assert report.total_score >= 36
    assert report.signals["readme_present"] is True


def test_cli_maturity_flag_outputs_json(tmp_path: Path, capsys) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    code = main(["--maturity", str(tmp_path)])
    assert code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert "maturity_level" in payload
    assert "total_score" in payload
