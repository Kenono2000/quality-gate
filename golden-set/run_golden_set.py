from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger("run_golden_set")

# Load .env file from project root if present (simple KEY=VALUE parser)
# Project root is 1 level up from this script: quality-gate/golden-set/ -> quality-gate/
SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
ENV_FILE = PROJECT_ROOT / ".env"
if ENV_FILE.is_file():
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            os.environ.setdefault(key, value)

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
QUERY_PATH = "/api/v1/query"

# Default golden-set file lives next to this script.
DEFAULT_GOLDEN_SET = SCRIPT_DIR / "golden_set.jsonl"
DEFAULT_REPORT = SCRIPT_DIR / "golden_set_report.json"
DEFAULT_SCORED_RESULTS = SCRIPT_DIR / "golden_results.json"


# ---------------------------------------------------------------------------
# Golden-set entry
# ---------------------------------------------------------------------------


class GoldenSetEntry:
    """A single golden-set case."""

    __slots__ = ("question", "expected_keywords", "roles", "tenant_id")

    def __init__(
        self,
        question: str,
        expected_keywords: list[str] | None = None,
        roles: list[str] | None = None,
        tenant_id: str = "default",
    ) -> None:
        self.question = question
        self.expected_keywords = expected_keywords or []
        self.roles = roles or ["engineer"]
        self.tenant_id = tenant_id


def load_golden_set(path: Path) -> list[GoldenSetEntry]:
    """Load golden-set cases from a JSONL file (newline-delimited JSON).

    Expected schema (from golden_set.jsonl):
    {
        "query": "...",                    # The question to ask
        "required_facts": [...],           # Keywords that should appear in answer
        "rbac_role": "role" or null,       # Single role for RBAC testing
        "category": "...",                 # Test category (direct_factual, rbac_edge, etc.)
        "expected_source": "...",          # Expected document source
        "expected_chunk": 0 or [0,1],      # Expected chunk index(es)
        "forbidden": [...],                # Keywords that should NOT appear
        "acceptable_refusals": bool,       # Whether "I don't know" is acceptable
        "sensitive": bool                  # Whether query involves sensitive data
    }

    Maps to GoldenSetEntry:
    - query → question
    - required_facts → expected_keywords
    - rbac_role → roles (wrapped in list, defaults to ["engineer"])
    """
    entries: list[GoldenSetEntry] = []
    raw_entries: list[dict] = []
    with path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(
                    f"Invalid JSON in {path} at line {lineno}: {exc}"
                ) from exc

            # Map JSONL schema to GoldenSetEntry
            question = obj.get("query") or obj.get("question")
            if not question:
                raise SystemExit(f"Missing 'query' or 'question' field at line {lineno}")

            expected_keywords = obj.get("required_facts") or obj.get("expected_keywords", [])

            # Handle rbac_role (single string or null) -> roles list
            rbac_role = obj.get("rbac_role")
            if rbac_role:
                roles = [rbac_role]
            else:
                roles = obj.get("roles", ["engineer"])

            tenant_id = obj.get("tenant_id", "default")

            entries.append(
                GoldenSetEntry(
                    question=question,
                    expected_keywords=expected_keywords,
                    roles=roles,
                    tenant_id=tenant_id,
                )
            )
            raw_entries.append(obj)
    if not entries:
        raise SystemExit(f"No entries found in golden set: {path}")
    return entries, raw_entries


# ---------------------------------------------------------------------------
# API wiring
# ---------------------------------------------------------------------------


def build_headers(
    entry: GoldenSetEntry,
    id_token: str | None,
    require_google: bool,
) -> dict[str, str]:
    """Build request headers for a golden-set entry.

    When Google auth is required, send a Bearer ID token. Otherwise fall back to
    the legacy dev ``X-User-Roles`` / ``X-Tenant-Id`` headers.
    """
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if require_google:
        if not id_token:
            raise SystemExit(
                "REQUIRE_GOOGLE_AUTH=true but GOLDEN_SET_ID_TOKEN is not set"
            )
        headers["Authorization"] = f"Bearer {id_token}"
    else:
        headers["X-User-Roles"] = json.dumps(entry.roles)
        headers["X-Tenant-Id"] = entry.tenant_id
    return headers


def rag_answer(
    client: httpx.Client,
    base_url: str,
    entry: GoldenSetEntry,
    id_token: str | None,
    require_google: bool,
    mode: str = "hybrid",
    thinking_budget: int = 0,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Call ``POST /api/v1/query`` for a single golden-set entry.

    Returns the parsed ``RAGResponse`` JSON augmented with request metadata
    (status, elapsed_ms, request_id, keyword_hits).
    """
    url = base_url.rstrip("/") + QUERY_PATH
    headers = build_headers(entry, id_token, require_google)
    payload = {
        "question": entry.question,
        "mode": mode,
        "thinking_budget": thinking_budget,
    }

    t_start = time.perf_counter()
    try:
        resp = client.post(url, json=payload, headers=headers, timeout=timeout)
    except httpx.RequestError as exc:
        logger.error("Request failed for %r: %s", entry.question, exc)
        return {
            "question": entry.question,
            "roles": entry.roles,
            "status": None,
            "error": f"request_error: {exc}",
            "elapsed_ms": round((time.perf_counter() - t_start) * 1000, 2),
            "answer": None,
            "citations": [],
            "confidence_score": 0.0,
            "authorized_roles_evaluated": entry.roles,
            "keyword_hits": [],
            "request_id": None,
        }

    elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
    request_id = resp.headers.get("x-request-id")

    result: dict[str, Any] = {
        "question": entry.question,
        "roles": entry.roles,
        "tenant_id": entry.tenant_id,
        "status": resp.status_code,
        "elapsed_ms": elapsed_ms,
        "request_id": request_id,
        "keyword_hits": [],
    }

    if resp.status_code != 200:
        result["error"] = f"HTTP {resp.status_code}: {resp.text[:200]}"
        result["answer"] = None
        result["citations"] = []
        result["confidence_score"] = 0.0
        result["authorized_roles_evaluated"] = entry.roles
        logger.warning(
            "Golden-set query %r -> HTTP %s", entry.question, resp.status_code
        )
        return result

    try:
        data = resp.json()
    except json.JSONDecodeError as exc:
        result["error"] = f"invalid_json: {exc}"
        result["answer"] = None
        result["citations"] = []
        result["confidence_score"] = 0.0
        result["authorized_roles_evaluated"] = entry.roles
        return result

    answer = data.get("answer", "") or ""
    result["answer"] = answer
    result["citations"] = data.get("citations", [])
    result["confidence_score"] = data.get("confidence_score", 0.0)
    result["authorized_roles_evaluated"] = data.get(
        "authorized_roles_evaluated", entry.roles
    )

    # Improved keyword-hit correctness signal with word-boundary awareness.
    answer_lower = answer.lower()
    import re
    result["keyword_hits"] = [
        kw for kw in entry.expected_keywords 
        if re.search(rf'\b{re.escape(kw.lower())}\b', answer_lower)
    ]

    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(results)
    ok = sum(1 for r in results if r["status"] == 200)
    blocked = sum(
        1
        for r in results
        if r["status"] == 200
        and "No authorized documentation found" in (r.get("answer") or "")
    )
    keyword_hits_total = sum(len(r.get("keyword_hits", [])) for r in results)
    avg_latency = (
        round(sum(r["elapsed_ms"] for r in results if r["elapsed_ms"]) / total, 2)
        if total
        else 0.0
    )
    return {
        "total": total,
        "ok": ok,
        "errors": total - ok,
        "no_auth_docs": blocked,
        "avg_latency_ms": avg_latency,
        "keyword_hit_rate": round(keyword_hits_total / total, 3) if total else 0.0,
    }


def write_report(
    results: list[dict[str, Any]],
    summary: dict[str, Any],
    path: Path,
) -> None:
    report = {"summary": summary, "results": results}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    logger.info("Wrote golden-set report to %s", path)


def write_scored_results(
    results: list[dict[str, Any]],
    golden_entries: list[dict],
    path: Path,
) -> None:
    """Write results in scorer-compatible JSONL format (one JSON per line)."""
    golden_by_question = {e["query"]: e for e in golden_entries}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for result in results:
            question = result.get("question")
            golden = golden_by_question.get(question, {})
            scored_entry = {
                "query": question,
                "category": golden.get("category", "unknown"),
                "pipeline_answer": result.get("answer", ""),
                "required_facts": golden.get("required_facts", []),
                "forbidden": golden.get("forbidden", []),
                "acceptable_refusals": golden.get("acceptable_refusals", False),
                "sensitive": golden.get("sensitive", False),
                "rbac_role": golden.get("rbac_role"),
                "expected_source": golden.get("expected_source"),
                "expected_chunk": golden.get("expected_chunk"),
            }
            fh.write(json.dumps(scored_entry, ensure_ascii=False) + "\n")
    logger.info("Wrote scored results to %s", path)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    parser = argparse.ArgumentParser(
        description="Run golden-set evaluation against the local RAG API."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("GOLDEN_SET_BASE_URL", DEFAULT_BASE_URL),
        help="Base URL of the running RAG API (default: %(default)s)",
    )
    parser.add_argument(
        "--golden-set",
        type=Path,
        default=Path(
            os.getenv("GOLDEN_SET_FILE", str(DEFAULT_GOLDEN_SET))
        ),
        help="Path to JSONL golden-set file (default: %(default)s)",
    )
    parser.add_argument(
        "--id-token",
        default=os.getenv("GOLDEN_SET_ID_TOKEN"),
        help="Google ID token when REQUIRE_GOOGLE_AUTH=true (loaded from .env)",
    )
    parser.add_argument(
        "--require-google",
        action="store_true",
        default=os.getenv("REQUIRE_GOOGLE_AUTH", "true").lower() == "true",
        help="Use Google OAuth Bearer auth instead of legacy dev headers",
    )
    parser.add_argument(
        "--mode",
        default="hybrid",
        help="Retrieval mode passed to /api/v1/query (default: hybrid)",
    )
    parser.add_argument(
        "--thinking-budget",
        type=int,
        default=0,
        help="thinking_budget passed to /api/v1/query (default: 0)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=DEFAULT_REPORT,
        help="Path to write the JSON report (default: golden_set_report.json next to script)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Per-request timeout in seconds (default: 120)",
    )
    args = parser.parse_args(argv)

    if not args.golden_set.exists():
        logger.error("Golden-set file not found: %s", args.golden_set)
        return 1

    entries, raw_entries = load_golden_set(args.golden_set)
    logger.info(
        "Loaded %d golden-set entries from %s", len(entries), args.golden_set
    )

    results: list[dict[str, Any]] = []
    with httpx.Client() as client:
        with ThreadPoolExecutor(max_workers=min(len(entries), 8)) as executor:
            futures = {
                executor.submit(
                    rag_answer,
                    client=client,
                    base_url=args.base_url,
                    entry=entry,
                    id_token=args.id_token,
                    require_google=args.require_google,
                    mode=args.mode,
                    thinking_budget=args.thinking_budget,
                    timeout=args.timeout,
                ): entry.question
                for entry in entries
            }
            for future in as_completed(futures):
                result = future.result()
                results.append(result)
                question = futures[future]
                status = result["status"]
                hits = result.get("keyword_hits", [])
                logger.info(
                    "q=%r status=%s hits=%s latency=%sms",
                    question,
                    status,
                    hits,
                    result["elapsed_ms"],
                )

    summary = summarize(results)
    logger.info("Golden-set summary: %s", summary)
    write_report(results, summary, args.report)

    # Also write scorer-compatible JSONL
    scored_path = DEFAULT_SCORED_RESULTS
    write_scored_results(results, raw_entries, scored_path)

    # Run scorer automatically
    try:
        from score_golden_set import score_results, print_scores
        scores = score_results(results, raw_entries)
        score_exit = print_scores(scores)
        if score_exit != 0:
            logger.warning("Golden-set scoring found failures")
            return score_exit
    except ImportError:
        logger.warning("score_golden_set module not found; skipping automatic scoring")

    # Non-zero exit if any request failed (useful in CI).
    return 0 if summary["errors"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
