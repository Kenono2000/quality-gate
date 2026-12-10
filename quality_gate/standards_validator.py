"""Deterministic validators for SQL idempotency and Markdown/MDHero standards."""

from __future__ import annotations

import re
from pathlib import Path

_DROP_TABLE_RE = re.compile(r"^\s*DROP\s+TABLE\b", re.IGNORECASE | re.MULTILINE)
_CREATE_TABLE_RE = re.compile(
    r"^\s*CREATE\s+TABLE\s+(?!IF\s+NOT\s+EXISTS\b)", re.IGNORECASE | re.MULTILINE
)
_CREATE_INDEX_RE = re.compile(
    r"^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!IF\s+NOT\s+EXISTS\b)",
    re.IGNORECASE | re.MULTILINE,
)
_FILE_URI_RE = re.compile(r"file:///")
_HTML_ANCHOR_RE = re.compile(r"<a\s+id=[\"'][^\"']*[\"']\s*>\s*</a>", re.IGNORECASE)


def validate_sql_idempotency(content: str, path: str = "schema.sql") -> list[str]:
    """Validate that SQL scripts are idempotent and free of destructive DROP TABLE."""
    errors: list[str] = []
    if _DROP_TABLE_RE.search(content):
        errors.append(
            f"{path}: destructive DROP TABLE is disallowed; use idempotent migrations."
        )
    if _CREATE_TABLE_RE.search(content):
        errors.append(f"{path}: CREATE TABLE must use IF NOT EXISTS.")
    if _CREATE_INDEX_RE.search(content):
        errors.append(f"{path}: CREATE INDEX must use IF NOT EXISTS.")
    return errors


def validate_markdown_standards(content: str, path: str = "README.md") -> list[str]:
    """Validate that Markdown avoids file:/// URIs and raw HTML anchor tags."""
    errors: list[str] = []
    if _FILE_URI_RE.search(content):
        errors.append(
            f"{path}: local file:/// URIs are disallowed in repository Markdown."
        )
    if _HTML_ANCHOR_RE.search(content):
        errors.append(
            f"{path}: raw HTML <a id='...'></a> anchors are disallowed (MDHero-unsafe)."
        )
    return errors


def validate_file(file_path: Path) -> list[str]:
    """Run the appropriate standards validator based on file extension."""
    suffix = file_path.suffix.lower()
    content = file_path.read_text(encoding="utf-8")
    if suffix == ".sql":
        return validate_sql_idempotency(content, str(file_path))
    if suffix == ".md":
        return validate_markdown_standards(content, str(file_path))
    return []
