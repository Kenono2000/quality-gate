# Testing Guide: Python Standard and Templates in quality-gate

This guide walks you through testing the **Python standard** (Ruff linting, AST static analysis, secret/conflict scanning) and the **project templates** (pyproject.toml, schema.sql, README.md) defined in the quality-gate `python-standards` plugin.

## Prerequisites

- Python `>=3.10` (this checkout uses Python 3.12.14)
- The `.venv` at `D:\src\quality-gate\.venv` already has `pytest`, `ruff`, and `quality-gate` installed.
- Activate the venv before running commands:

```powershell
D:\src\quality-gate\.venv\Scripts\activate.ps1
```

Or call executables directly:

```powershell
D:\src\quality-gate\.venv\Scripts\python.exe -m pytest tests/
D:\src\quality-gate\.venv\Scripts\ruff.exe check --select E,W,F,I,B,S quality_gate/
```

---

## Part 1: Test the Python Standard

The Python standard is enforced across multiple layers:

| Layer | What it checks | Tool / Module |
|-------|---------------|---------------|
| **Ruff lint** | `E,W,F,I,B,S` rule violations on `.py` files | `ruff check --select E,W,F,I,B,S` |
| **AST static analysis** | `exec`, `eval`, `__import__`, `pickle`, `dill`, `torch.load` | `quality_gate.pipeline._check_python_ast` |
| **Secret scanning** | Hardcoded AWS keys, GitHub tokens, private keys, DB connection strings, API keys | `quality_gate.pipeline.SECRET_PATTERNS` |
| **Merge conflicts** | `<<<<<<<`, `=======`, `>>>>>>>` markers | `quality_gate.pipeline.CONFLICT_RE` |
| **Scope guard** | Paths outside `--allow-prefix` | `quality_gate.pipeline.ScopeGuard` |
| **Standards validator** | SQL idempotency + Markdown standards | `quality_gate.standards_validator` |

### Step 1.1 — Run Ruff on Python source files

From the repo root:

```powershell
D:\src\quality-gate\.venv\Scripts\ruff.exe check --select E,W,F,I,B,S quality_gate/ tests/
```

**Expected behavior:**
- Ruff returns exit code `0` if no violations.
- Ruff returns exit code `1` and lists violations (e.g., `E501` line-too-long, `F401` unused import, `S101` assert) if any rule fails.
- `--select E,W,F,I,B,S` matches the rule set required by `AGENTS.md` and the `python-project-template` SKILL.md.

To auto-fix fixable violations:

```powershell
D:\src\quality-gate\.venv\Scripts\ruff.exe check --select E,W,F,I,B,S --fix quality_gate/ tests/
```

### Step 1.2 — Run the full pytest suite (includes Python standard tests)

```powershell
D:\src\quality-gate\.venv\Scripts\python.exe -m pytest tests/ -v
```

**Expected behavior:** All tests pass. As of this checkout, 37/37 tests pass.

The Python-standard-relevant tests live in:
- `tests/test_quality_gate.py` — pipeline, Ruff integration, secret/conflict scanning, scope guard, diff-hunk scoping, proof attestation (`--prove`), SARIF output.
- `tests/test_standards_validator.py` — SQL idempotency and Markdown validators.
- `tests/test_governance_toolkit.py` — `StaticPolicyScanner` (AST unsafe execution/deserialization), `PolicyBundle`, `RuntimeToolPEP`, `RolePolicy`, `AuditLogger`.

### Step 1.3 — Test the quality-gate CLI on Python files

```powershell
# Full-file mode (no git scope): inspects everything
D:\src\quality-gate\.venv\Scripts\quality-gate.exe quality_gate\standards_validator.py --no-ruff

# Diff mode (staged changes only): inspects only changed line ranges
D:\src\quality-gate\.venv\Scripts\quality-gate.exe --staged --no-ruff

# Write a verifiable QualityProofAttestation
D:\src\quality-gate\.venv\Scripts\quality-gate.exe quality_gate\standards_validator.py --no-ruff --prove .pytest_cache/quality_proof.json

# Emit SARIF 2.1.0 for CI
D:\src\quality-gate\.venv\Scripts\quality-gate.exe quality_gate\standards_validator.py --no-ruff --sarif
```

**Expected exit codes:** `0` = passed, `1` = failed (blocking findings).

### Step 1.4 — Test Python AST static analysis directly

```powershell
D:\src\quality-gate\.venv\Scripts\python.exe - <<'EOF'
from quality_gate.pipeline import _check_python_ast

# Clean code -> no findings
clean = "def add(a: int, b: int) -> int:\n    return a + b\n"
print(_check_python_ast("clean.py", clean))

# Unsafe execution -> blocked
bad = 'import subprocess\nsubprocess.run("ls", shell=True)\neval("1+1")\n'
print(_check_python_ast("bad.py", bad))
EOF
```

### Step 1.5 — Test secret and conflict detection

```powershell
D:\src\quality-gate\.venv\Scripts\python.exe - <<'EOF'
from quality_gate.pipeline import QualityControlPipeline

pipeline = QualityControlPipeline(use_ruff=False)

# Should FAIL: AWS access key + merge conflict
report = pipeline.evaluate_files({
    "config.py": "AKIA1234567890ABCDEF\n",
    "README.md": "<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> main\n",
})
print("passed:", report.passed)
print("blocking:", report.blocking_count)
for f in report.findings:
    print(f"  [{f.rule_id}] {f.path}:{f.line} -> {f.message}")
EOF
```

**Expected:** `passed: False`, findings include `SEC-001` and `GIT-001`.

---

## Part 2: Test the Templates (python-project-template skill)

The templates are defined in:

```
.agents\plugins\python-standards\skills\python-project-template\SKILL.md
```

They provide four on-demand templates:
1. `pyproject.toml` (Ruff + Pytest)
2. `schema.sql` (idempotent PostgreSQL)
3. `README.md` (minimal whitespace, MDHero-safe)
4. `.agents/plugins.json` (consume `python-standards` in another repo)

The deterministic validators that back these templates live in `quality_gate\standards_validator.py`.

### Step 2.1 — Test the SQL idempotency validator (schema.sql template)

The template requires: no `DROP TABLE`, `CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`.

```powershell
D:\src\quality-gate\.venv\Scripts\python.exe - <<'EOF'
from quality_gate.standards_validator import validate_sql_idempotency, validate_file
from pathlib import Path
import tempfile, os

# Valid idempotent SQL -> no errors
valid_sql = """
CREATE TABLE IF NOT EXISTS items (id BIGSERIAL PRIMARY KEY);
CREATE INDEX IF NOT EXISTS idx_items_id ON items (id);
"""
print("valid:", validate_sql_idempotency(valid_sql))

# Invalid SQL -> 3 errors (DROP TABLE, missing IF NOT EXISTS x2)
invalid_sql = """
DROP TABLE users;
CREATE TABLE users (id INT);
CREATE INDEX idx_u ON users (id);
"""
errors = validate_sql_idempotency(invalid_sql)
print("invalid error count:", len(errors))
for e in errors:
    print("  -", e)

# validate_file dispatches by .sql extension
with tempfile.TemporaryDirectory() as d:
    p = Path(d) / "schema.sql"
    p.write_text("DROP TABLE foo;\n", encoding="utf-8")
    print("validate_file .sql:", len(validate_file(p)) == 1)

    p2 = Path(d) / "app.py"
    p2.write_text("print('ok')\n", encoding="utf-8")
    print("validate_file .py:", validate_file(p2) == [])
EOF
```

**Expected:** valid SQL returns `[]`; invalid SQL returns 3 errors; `.sql` files dispatch to the SQL validator, `.py` files return `[]`.

### Step 2.2 — Test the Markdown standards validator (README.md template)

The template requires: no `file:///` URIs, no raw HTML `<a id="..."></a>` anchors.

```powershell
D:\src\quality-gate\.venv\Scripts\python.exe - <<'EOF'
from quality_gate.standards_validator import validate_markdown_standards

# Clean markdown -> no errors
clean_md = "# Title\nSee [guardrails](quality_gate/standards_validator.py).\n"
print("clean:", validate_markdown_standards(clean_md))

# Violations: HTML anchor + file:/// URI -> 2 errors
dirty_md = '<a id="top"></a>\nSee [local](file:///c:/src/repo/README.md).\n'
errors = validate_markdown_standards(dirty_md)
print("dirty error count:", len(errors))
for e in errors:
    print("  -", e)
EOF
```

**Expected:** clean markdown returns `[]`; dirty markdown returns 2 errors.

### Step 2.3 — Scaffold a test project from the templates

Create a temporary directory and write the three template files (pyproject.toml, schema.sql, README.md) exactly as they appear in `SKILL.md`, then validate them:

```powershell
# Create a scratch project
mkdir C:\tmp\qg-test-project
cd C:\tmp\qg-test-project

# 1. pyproject.toml (from SKILL.md section 1)
# 2. schema.sql (from SKILL.md section 2)
# 3. README.md (from SKILL.md section 3)
```

Then run the validators against them:

```powershell
D:\src\quality-gate\.venv\Scripts\python.exe - <<'EOF'
from quality_gate.standards_validator import validate_file
from pathlib import Path

for f in [Path("schema.sql"), Path("README.md")]:
    errors = validate_file(f)
    print(f"{f}: {len(errors)} error(s)")
    for e in errors:
        print("  -", e)
EOF
```

And run Ruff on the project:

```powershell
D:\src\quality-gate\.venv\Scripts\ruff.exe check --select E,W,F,I,B,S .
```

### Step 2.4 — Test the `python-standards` plugin wiring

The plugin is consumed via `.agents/plugins.json`. To test wiring in a sibling repo:

```json
{
  "plugins": [
    {
      "path": "../quality-gate/.agents/plugins/python-standards"
    }
  ]
}
```

This loads:
- `rules/AGENTS.md` — prompt-level rules (Ruff `E,W,F,I,B,S`, idempotent SQL, MDHero-safe Markdown, no `file:///`, README sync)
- `skills/python-project-template/SKILL.md` — on-demand templates
- `hooks.json` — `PostToolUse` hook running `ruff check --select E,W,F,I,B,S` after file edits

---

## Part 3: Quick One-Liner Test Commands

Copy-paste these to verify everything works end-to-end:

```powershell
# 1. Run the full test suite
D:\src\quality-gate\.venv\Scripts\python.exe -m pytest tests/ -q

# 2. Run Ruff on Python sources (matches AGENTS.md rule set)
D:\src\quality-gate\.venv\Scripts\ruff.exe check --select E,W,F,I,B,S quality_gate/ tests/

# 3. Test standards validator (SQL + Markdown)
D:\src\quality-gate\.venv\Scripts\python.exe -m pytest tests/test_standards_validator.py -v

# 4. Test Python AST / secret scanning via CLI
D:\src\quality-gate\.venv\Scripts\quality-gate.exe quality_gate\standards_validator.py --no-ruff --prove .pytest_cache/quality_proof.json

# 5. Run governance / access-control / audit tests
D:\src\quality-gate\.venv\Scripts\python.exe -m pytest tests/test_governance.py tests/test_governance_toolkit.py -v
```

---

## Part 4: Expected Results Summary

| Test | Command | Pass criteria |
|------|---------|---------------|
| Full pytest suite | `python -m pytest tests/ -q` | 37/37 passed, exit 0 |
| Ruff on `quality_gate/` | `ruff check --select E,W,F,I,B,S quality_gate/` | Exit 0 (or only E501 if line-length not configured) |
| SQL idempotency (valid) | `validate_sql_idempotency(valid_sql)` | Returns `[]` |
| SQL idempotency (invalid) | `validate_sql_idempotency(invalid_sql)` | Returns 3 errors |
| Markdown (clean) | `validate_markdown_standards(clean_md)` | Returns `[]` |
| Markdown (dirty) | `validate_markdown_standards(dirty_md)` | Returns 2 errors |
| CLI proof attestation | `quality-gate ... --prove proof.json` | Exit 0, `proof.json` has `passed: true` |
| CLI SARIF | `quality-gate ... --sarif` | Exit 1 on findings, emits SARIF 2.1.0 |

---

## Notes

- The quality-gate source itself currently has many pre-existing `E501` (line-too-long) Ruff findings because no `line-length` is set in `pyproject.toml` (defaults to 88). The `python-project-template` SKILL.md sets `line-length = 100` and `target-version = "py311"` in its `[tool.ruff]` config, which is the recommended standard for new projects.
- Use `uv run --with ruff` / `uv run --with pytest` as a fallback when `.venv\Scripts\python.exe` is locked or missing modules (per `AGENTS.md`).
- All tests are deterministic and do not require network access.