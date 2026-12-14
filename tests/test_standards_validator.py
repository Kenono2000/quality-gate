"""Unit tests for SQL idempotency and Markdown standards validators."""

from pathlib import Path

from quality_gate.standards_validator import (
    validate_file,
    validate_markdown_standards,
    validate_sql_idempotency,
)


def test_sql_idempotency_passes_valid_script() -> None:
    sql = (
        "CREATE TABLE IF NOT EXISTS items (id BIGSERIAL PRIMARY KEY);\n"
        "CREATE INDEX IF NOT EXISTS idx_items_id ON items (id);\n"
    )
    assert validate_sql_idempotency(sql) == []  # noqa: S101


def test_sql_idempotency_flags_drop_and_missing_if_not_exists() -> None:
    sql = (
        "DROP TABLE users;\n"
        "CREATE TABLE users (id INT);\n"
        "CREATE INDEX idx_u ON users (id);\n"
    )
    errors = validate_sql_idempotency(sql)
    assert len(errors) == 3  # noqa: S101


def test_markdown_standards_passes_clean_markdown() -> None:
    md = "# Title\nSee [guardrails](quality_gate/standards_validator.py).\n"
    assert validate_markdown_standards(md) == []  # noqa: S101


def test_markdown_standards_flags_file_uri_and_html_anchor() -> None:
    md = '<a id="top"></a>\nSee [local](file:///c:/src/repo/README.md).\n'
    errors = validate_markdown_standards(md)
    assert len(errors) == 2  # noqa: S101


def test_validate_file_dispatches_by_extension(tmp_path: Path) -> None:
    sql_file = tmp_path / "schema.sql"
    sql_file.write_text("DROP TABLE foo;\n", encoding="utf-8")
    assert len(validate_file(sql_file)) == 1  # noqa: S101

    py_file = tmp_path / "app.py"
    py_file.write_text("print('ok')\n", encoding="utf-8")
    assert validate_file(py_file) == []  # noqa: S101

    copy_sql = tmp_path / "evil.sql"
    copy_sql.write_text("COPY t FROM PROGRAM 'id';\n", encoding="utf-8")
    assert any("CVE-2026-150649" in err for err in validate_file(copy_sql))  # noqa: S101

    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(
        "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: letta\n    ports:\n      - \"5432:5432\"\n",
        encoding="utf-8",
    )
    assert len(validate_file(compose_file)) == 2  # noqa: S101
