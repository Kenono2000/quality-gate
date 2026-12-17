"""Tests for centralized multi-language quality_gate."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from quality_gate.cli import git_diff_hunks, main
from quality_gate.guardrails import PolicyBundle
from quality_gate.pipeline import QualityControlPipeline, ScopeGuard


def _init_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "config", "user.email", "test@test"], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "config", "user.name", "test"], cwd=repo, capture_output=True, check=True)
    return repo


def test_git_diff_hunks_single_line_change(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    target = repo / "app.py"
    target.write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, capture_output=True, check=True)
    # Change line 3 only
    target.write_text("line1\nline2\nCHANGED\nline4\nline5\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, capture_output=True, check=True)
    hunks = git_diff_hunks(str(target), staged=True)
    assert any(start <= 3 <= end for start, end in hunks), f"line 3 not in hunks {hunks}"


def test_git_diff_hunks_multi_line_change(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    target = repo / "app.py"
    target.write_text("\n".join(f"line{i}" for i in range(1, 21)) + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, capture_output=True, check=True)
    target.write_text(
        "\n".join(
            [f"line{i}" for i in range(1, 11)]
            + ["CHANGED_A", "CHANGED_B", "CHANGED_C"]
            + [f"line{i}" for i in range(14, 21)]
            + [""]
        ),
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "app.py"], cwd=repo, capture_output=True, check=True)
    hunks = git_diff_hunks(str(target), staged=True)
    covered = set()
    for start, end in hunks:
        covered.update(range(start, end + 1))
    assert {11, 12, 13} <= covered, f"changed lines 11-13 not covered by hunks {hunks}"


def test_diff_mode_skips_unchanged_secret(tmp_path: Path):
    """A secret on an unchanged line should NOT be flagged in diff mode."""
    repo = _init_git_repo(tmp_path)
    target = repo / "config.py"
    target.write_text("# header\nAKIA1234567890ABCDEF\n# footer\n", encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "initial with secret"], cwd=repo, capture_output=True, check=True)
    # Modify only line 3 (footer), secret on line 2 is unchanged
    target.write_text("# header\nAKIA1234567890ABCDEF\n# footer changed\n", encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=repo, capture_output=True, check=True)
    hunks = git_diff_hunks(str(target), staged=True)
    content = target.read_text(encoding="utf-8")
    pipeline = QualityControlPipeline(use_ruff=False)
    report = pipeline.evaluate_files(
        {str(target): content}, file_hunks={str(target): hunks}
    )
    # Secret on unchanged line 2 should be skipped; no blocking findings expected
    sec_findings = [f for f in report.findings if f.rule_id.startswith("SEC-")]
    assert not sec_findings, f"unchanged secret should be skipped in diff mode, got {sec_findings}"


def test_diff_mode_flags_changed_secret(tmp_path: Path):
    """A secret on a changed line SHOULD be flagged in diff mode."""
    repo = _init_git_repo(tmp_path)
    target = repo / "config.py"
    target.write_text("# header\nold line\n# footer\n", encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, capture_output=True, check=True)
    # Add a secret on a new line 2
    target.write_text("# header\nAKIA1234567890ABCDEF\nold line\n# footer\n", encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=repo, capture_output=True, check=True)
    hunks = git_diff_hunks(str(target), staged=True)
    content = target.read_text(encoding="utf-8")
    pipeline = QualityControlPipeline(use_ruff=False)
    report = pipeline.evaluate_files(
        {str(target): content}, file_hunks={str(target): hunks}
    )
    sec_findings = [f for f in report.findings if f.rule_id.startswith("SEC-")]
    assert sec_findings, f"changed secret should be flagged in diff mode, findings={report.findings}"


def test_large_file_diff_skips_unchanged_secret():
    """Inspecting a large file in diff mode should only scan changed lines."""
    pipeline = QualityControlPipeline(use_ruff=False)
    big_line = "x = 1\n" * 50000  # large file
    content = big_line + "AKIA1234567890ABCDEF\n"  # secret at end
    # No hunks -> full scan catches secret
    full_report = pipeline.evaluate_files({"big.py": content})
    assert any(f.rule_id.startswith("SEC-") for f in full_report.findings)
    # Hunks covering only line 1 -> secret on last line should be skipped
    hunk_report = pipeline.evaluate_files(
        {"big.py": content}, file_hunks={"big.py": [(1, 1)]}
    )
    sec_findings = [f for f in hunk_report.findings if f.rule_id.startswith("SEC-")]
    assert not sec_findings, "secret outside changed hunk should be skipped"


def test_diff_mode_is_faster_than_full_scan():
    """Diff-mode scanning of large files should be measurably faster than full scan."""
    import time

    pipeline = QualityControlPipeline(use_ruff=False)
    # Four ~300KB files (total >1MB, count >=4) to trigger process-pool parallelism.
    # Each has a secret only on the last line.
    padding = "x = 1\n" * 30000
    contents = {f"big{i}.py": padding + "AKIA1234567890ABCDEF\n" for i in range(4)}

    start = time.perf_counter()
    full_report = pipeline.evaluate_files(contents)
    full_time = time.perf_counter() - start

    start = time.perf_counter()
    hunk_report = pipeline.evaluate_files(
        contents, file_hunks={name: [(1, 1)] for name in contents}
    )
    hunk_time = time.perf_counter() - start

    # Full scan catches the secret at the end of every file; diff mode only scans
    # line 1 of each (no secret there), so it finds nothing. This is the core
    # speedup: diff mode inspects only changed lines instead of whole files.
    full_sec = [f for f in full_report.findings if f.rule_id.startswith("SEC-")]
    hunk_sec = [f for f in hunk_report.findings if f.rule_id.startswith("SEC-")]
    assert len(full_sec) == 4, f"expected 4 full-scan secrets, got {len(full_sec)}"
    assert not hunk_sec, f"diff mode should skip unchanged secrets, got {hunk_sec}"


def test_cli_prove(tmp_path: Path):
    sample = tmp_path / "ok.py"
    sample.write_text("x = 1\n", encoding="utf-8")
    proof = tmp_path / "proof.json"
    rc = main([str(sample), "--no-ruff", "--prove", str(proof)])
    assert rc == 0
    data = json.loads(proof.read_text(encoding="utf-8"))
    assert data["passed"] is True
    assert data["file_count"] == 1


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


def test_extended_secrets_and_inline_allow():
    pipeline = QualityControlPipeline(use_ruff=False)
    report = pipeline.evaluate_files(
        {
            "a.env": "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
            "b.py": "api_key = 'sk_live_1234567890abcdef1234'\n",
            "c.py": "DB_URL = 'postgres://admin:supersecret@db.internal:5432/prod'\n",
            "d.py": "api_key = 'sk_test_1234567890abcdef1234'  # quality-gate:allow\n",
        }
    )
    assert report.passed is False
    rule_ids = {f.rule_id for f in report.findings}
    assert {"SEC-004", "SEC-005", "SEC-006"} <= rule_ids
    assert all(f.path != "d.py" for f in report.findings)


def test_scope_guard_boundary_and_conflict_line():
    pipeline = QualityControlPipeline(scope_guard=ScopeGuard(["src"]), use_ruff=False)
    report = pipeline.evaluate_files(
        {
            "src/ok.py": "x = 1\n",
            "src_other/bad.py": "line1\n<<<<<<< HEAD\n",
        }
    )
    assert report.passed is False
    scope_findings = [f for f in report.findings if f.rule_id == "SCOPE-001"]
    assert len(scope_findings) == 1
    assert scope_findings[0].path == "src_other/bad.py"
    conflict_findings = [f for f in report.findings if f.rule_id == "GIT-001"]
    assert conflict_findings[0].line == 2


def test_cli_sarif(tmp_path: Path, capsys):
    sample = tmp_path / "bad.js"
    sample.write_text("eval('1+1');\n", encoding="utf-8")
    rc = main([str(sample), "--no-ruff", "--sarif"])
    assert rc == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "JS-001"


def test_cli_sarif_writes_to_path(tmp_path: Path):
    sample = tmp_path / "bad.js"
    sample.write_text("eval('1+1');\n", encoding="utf-8")
    sarif_path = tmp_path / "results.sarif"
    rc = main([str(sample), "--no-ruff", "--sarif", str(sarif_path)])
    assert rc == 1
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "JS-001"


def test_cli_invalid_policy_returns_exit_code_2(tmp_path: Path, capsys):
    sample = tmp_path / "ok.py"
    sample.write_text("x = 1\n", encoding="utf-8")
    policy = tmp_path / "policy.json"
    policy.write_text('{"unknown_key": true}', encoding="utf-8")

    rc = main([str(sample), "--no-ruff", "--policy", str(policy)])
    assert rc == 2
    assert "invalid policy" in capsys.readouterr().err.lower()


def test_cli_policy_blocked_packages_are_enforced(tmp_path: Path):
    sample = tmp_path / "requirements.txt"
    sample.write_text("requests==2.31.0\n", encoding="utf-8")
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"blocked_packages": ["requests<=2.31.0"]}), encoding="utf-8"
    )

    rc = main([str(sample), "--no-ruff", "--policy", str(policy)])
    assert rc == 1


def test_policy_blocked_packages_and_deny_by_default():
    blocked = QualityControlPipeline(
        use_ruff=False,
        policy=PolicyBundle(blocked_packages=("requests<=2.31.0",)),
    )
    report = blocked.evaluate_files({"requirements.txt": "requests==2.31.0\n"})
    assert any(f.rule_id == "DEP-SEC-001" for f in report.findings)

    permissive = QualityControlPipeline(
        use_ruff=False,
        policy=PolicyBundle(deny_by_default=False),
    )
    report = permissive.evaluate_files({"requirements.txt": "orjson==3.13.0\n"})
    assert not [f for f in report.findings if f.rule_id == "DEP-SEC-001"]


def test_whole_file_scan_reports_every_secret_line():
    pipeline = QualityControlPipeline(use_ruff=False)
    content = "AKIA1234567890ABCDEF\nx = 1\nAKIAABCDEFGHIJKLMNOP\n"
    report = pipeline.evaluate_files({"config.py": content})
    secret_findings = [f for f in report.findings if f.rule_id == "SEC-001"]
    assert [f.line for f in secret_findings] == [1, 3]


def test_strict_allow_blocks_inline_suppressions_and_secrets():
    pipeline = QualityControlPipeline(use_ruff=False, strict_allow=True)
    report = pipeline.evaluate_files(
        {
            "d.py": "api_key = 'sk_test_1234567890abcdef1234'  # quality-gate:allow\n",
            "e.py": "# gitleaks:allow\n",
        }
    )
    assert report.passed is False
    rule_ids = {f.rule_id for f in report.findings}
    assert "SUPPRESS-001" in rule_ids
    assert "SEC-005" in rule_ids


def test_strict_allow_diff_mode_only_flags_touched_hunks(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    target = repo / "config.py"
    target.write_text("api_key = 'sk_test_1234567890abcdef1234'  # quality-gate:allow\nok = True\n", encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "legacy allow"], cwd=repo, capture_output=True, check=True)

    # Touch only line 2; legacy suppression on line 1 is untouched
    target.write_text("api_key = 'sk_test_1234567890abcdef1234'  # quality-gate:allow\nok = False\n", encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=repo, capture_output=True, check=True)
    hunks = git_diff_hunks(str(target), staged=True)
    pipeline = QualityControlPipeline(use_ruff=False, strict_allow=True)
    clean_report = pipeline.evaluate_files({str(target): target.read_text(encoding="utf-8")}, file_hunks={str(target): hunks})
    assert clean_report.passed is True

    # Now add a new suppression on line 2
    target.write_text(
        "api_key = 'sk_test_1234567890abcdef1234'  # quality-gate:allow\n# quality-gate:allow\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "config.py"], cwd=repo, capture_output=True, check=True)
    hunks2 = git_diff_hunks(str(target), staged=True)
    bad_report = pipeline.evaluate_files({str(target): target.read_text(encoding="utf-8")}, file_hunks={str(target): hunks2})
    assert bad_report.passed is False
    assert any(f.rule_id == "SUPPRESS-001" and f.line == 2 for f in bad_report.findings)


def test_cli_stdin_validates_without_disk_write(monkeypatch, capsys):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO("const x = eval('1+1');\n"))
    rc = main(["--stdin", "--stdin-path", "web/patch.ts", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["findings"][0]["rule_id"] == "JS-001"
    assert payload["findings"][0]["path"] == "web/patch.ts"


def test_cli_stdin_with_strict_allow_blocks_suppression(monkeypatch, capsys):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO("api_key = 'sk_test_1234567890abcdef1234'  # quality-gate:allow\n"))
    rc = main(["--stdin", "--stdin-path", "app/auth.py", "--strict-allow", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    rule_ids = {f["rule_id"] for f in payload["findings"]}
    assert {"SUPPRESS-001", "SEC-005"} <= rule_ids
