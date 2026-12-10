---
name: python-project-template
description: Reusable Python project templates (pyproject.toml with Ruff/Pytest, idempotent schema.sql, and minimal-whitespace README.md) based on enterprise-rag-pgvector-rbac.
---

# Python Project Templates

Use these templates when scaffolding or standardizing a Python repository.

## 1. `pyproject.toml` (Ruff + Pytest)
```toml
[project]
name = "my-service"
version = "0.1.0"
requires-python = ">=3.11"

[tool.ruff]
line-length = 100
target-version = "py311"

[tool.ruff.lint]
select = ["E", "W", "F", "I", "B", "S"]

[tool.ruff.lint.per-file-ignores]
"tests/**/*.py" = ["S101"]

[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-q"
```

## 2. `schema.sql` (Idempotent PostgreSQL Template)
```sql
CREATE TABLE IF NOT EXISTS items (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_items_name ON items (name);
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_items_updated') THEN
        -- CREATE TRIGGER trg_items_updated ...
        NULL;
    END IF;
END $$;
-- ALTER OBJECT (idempotent migrations)
ALTER TABLE items ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;
```

## 3. `README.md` (Minimal Whitespace & MDHero-Safe)
```markdown
# Project Name
Short one-line description.
**Contents:** [Architecture](#architecture) | [Setup](#setup) | [Usage](#usage)
## Architecture
```mermaid
%%{init: {'theme': 'base', 'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25}}}%%
flowchart LR
    A["Client"] -->|"Request"| B["API"] -->|"Query"| C["Database"]
```
## Setup
```powershell
uv sync
uv run --with pytest python -m pytest
```
## Usage
```powershell
uv run --with ruff python -m ruff check --select E,W,F,I,B,S .
```
```

## 4. `.agents/plugins.json` (Consume `python-standards` in Another Repo)
```json
{
  "plugins": [
    {
      "path": "../quality-gate/.agents/plugins/python-standards"
    }
  ]
}
```
