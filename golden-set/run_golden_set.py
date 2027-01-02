from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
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
DEFAULT_REPORT = SCRIPT_DIR / "golden_set_human_report.json"
DEFAULT_SCORED_RESULTS = SCRIPT_DIR / "golden_set_machine_report.json"


# ---------------------------------------------------------------------------
# Golden-set entry (complete schema mapping from golden_set.jsonl)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class GoldenSetEntry:
    """A single golden-set case with full schema from golden_set.jsonl."""

    query: str
    category: str
    expected_source: str | None
    expected_chunk: list[int] | None  # Always normalized to list[int] or None
    required_facts: list[str]
    forbidden: list[str]
    acceptable_refusals: bool
    rbac_role: str | None
    sensitive: bool
    tenant_id: str = "default"

    @property
    def roles(self) -> list[str]:
        """Roles to send in X-User-Roles header (for dev auth mode)."""
        return [self.rbac_role] if self.rbac_role else ["disciple"]


def normalize_expected_chunk(val: int | list[int] | None) -> list[int] | None:
    """Normalize expected_chunk to list[int] or None."""
    if val is None:
        return None
    if isinstance(val, int):
        return [val]
    if isinstance(val, list):
        return val
    raise TypeError(f"expected_chunk must be int, list[int], or None, got {type(val)}")


def load_golden_set(path: Path) -> tuple[list[GoldenSetEntry], list[dict]]:
    """Load golden-set cases from a JSONL file (newline-delimited JSON).

    Expected schema (from golden_set.jsonl):
    {
        "query": "...",
        "category": "...",
        "expected_source": "...",
        "expected_chunk": 0 or [0,1] or null,
        "required_facts": [...],
        "forbidden": [...],
        "acceptable_refusals": bool,
        "rbac_role": "role" or null,
        "sensitive": bool,
        "tenant_id": "..." (optional)
    }

    Returns:
        (entries, raw_entries) where entries are GoldenSetEntry objects
        and raw_entries are the original dicts for scorer compatibility.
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

            # Validate required fields
            query = obj.get("query")
            if not query:
                raise SystemExit(f"Missing 'query' field at line {lineno}")

            category = obj.get("category")
            if not category:
                raise SystemExit(f"Missing 'category' field at line {lineno}")

            expected_chunk = normalize_expected_chunk(obj.get("expected_chunk"))

            entry = GoldenSetEntry(
                query=query,
                category=category,
                expected_source=obj.get("expected_source"),
                expected_chunk=expected_chunk,
                required_facts=obj.get("required_facts", []),
                forbidden=obj.get("forbidden", []),
                acceptable_refusals=obj.get("acceptable_refusals", False),
                rbac_role=obj.get("rbac_role"),
                sensitive=obj.get("sensitive", False),
                tenant_id=obj.get("tenant_id", "default"),
            )
            entries.append(entry)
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
    (status, elapsed_ms, request_id, keyword_hits, citation_validation).
    """
    url = base_url.rstrip("/") + QUERY_PATH
    headers = build_headers(entry, id_token, require_google)
    payload = {
        "question": entry.query,
        "mode": mode,
        "thinking_budget": thinking_budget,
    }

    t_start = time.perf_counter()
    try:
        resp = client.post(url, json=payload, headers=headers, timeout=timeout)
    except httpx.RequestError as exc:
        logger.error("Request failed for %r: %s", entry.query, exc)
        return {
            "query": entry.query,
            "category": entry.category,
            "roles": entry.roles,
            "tenant_id": entry.tenant_id,
            "status": None,
            "error": f"request_error: {exc}",
            "elapsed_ms": round((time.perf_counter() - t_start) * 1000, 2),
            "answer": None,
            "citations": [],
            "confidence_score": 0.0,
            "authorized_roles_evaluated": entry.roles,
            "keyword_hits": [],
            "citation_validation": {"expected_source": False, "expected_chunk": False},
            "request_id": None,
        }

    elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
    request_id = resp.headers.get("x-request-id")

    result: dict[str, Any] = {
        "query": entry.query,
        "category": entry.category,
        "roles": entry.roles,
        "tenant_id": entry.tenant_id,
        "status": resp.status_code,
        "elapsed_ms": elapsed_ms,
        "request_id": request_id,
        "keyword_hits": [],
        "citation_validation": {"expected_source": False, "expected_chunk": False},
    }

    if resp.status_code != 200:
        result["error"] = f"HTTP {resp.status_code}: {resp.text[:200]}"
        result["answer"] = None
        result["citations"] = []
        result["confidence_score"] = 0.0
        result["authorized_roles_evaluated"] = entry.roles
        logger.warning(
            "Golden-set query %r -> HTTP %s", entry.query, resp.status_code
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
    citations = data.get("citations", [])
    result["answer"] = answer
    result["citations"] = citations
    result["confidence_score"] = data.get("confidence_score", 0.0)
    result["authorized_roles_evaluated"] = data.get(
        "authorized_roles_evaluated", entry.roles
    )

    # Keyword hits with word-boundary awareness
    answer_lower = answer.lower()
    import re
    result["keyword_hits"] = [
        kw for kw in entry.required_facts
        if re.search(rf'\b{re.escape(kw.lower())}\b', answer_lower)
    ]

    # Citation validation against expected_source / expected_chunk
    citation_source_ok = False
    citation_chunk_ok = False

    if entry.expected_source:
        # Check if any citation matches expected_source (document_id, source_id, filename, doc_id)
        citation_source_ok = any(
            c.get("document_id") == entry.expected_source
            or c.get("source_id") == entry.expected_source
            or c.get("filename") == entry.expected_source
            or c.get("doc_id") == entry.expected_source
            or entry.expected_source in str(c.get("source_id", ""))
            for c in citations
        )
    else:
        # No expected source = out of scope, any citation is unexpected
        citation_source_ok = len(citations) == 0

    if entry.expected_chunk is not None:
        # Check if any citation chunk_index is in expected_chunk list
        citation_chunk_ok = any(
            c.get("chunk_index") in entry.expected_chunk
            for c in citations
        )
    else:
        # No expected chunk = out of scope
        citation_chunk_ok = len(citations) == 0

    result["citation_validation"] = {
        "expected_source": citation_source_ok,
        "expected_chunk": citation_chunk_ok,
    }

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
    citation_source_ok = sum(
        1 for r in results if r.get("citation_validation", {}).get("expected_source")
    )
    citation_chunk_ok = sum(
        1 for r in results if r.get("citation_validation", {}).get("expected_chunk")
    )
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
        "citation_source_accuracy": round(citation_source_ok / total, 3) if total else 0.0,
        "citation_chunk_accuracy": round(citation_chunk_ok / total, 3) if total else 0.0,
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
            question = result.get("query")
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
                # Add citation validation for scorer
                "citation_validation": result.get("citation_validation", {}),
                "citations": result.get("citations", []),
                "elapsed_ms": result.get("elapsed_ms"),
                "token_usage": result.get("token_usage", {}),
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
    # New: latency and token thresholds
    parser.add_argument(
        "--max-latency-ms",
        type=float,
        default=30000.0,
        help="Maximum acceptable latency per query in ms (default: 30000)",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=4000,
        help="Maximum acceptable output tokens per query (default: 4000)",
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
    with ThreadPoolExecutor(max_workers=min(len(entries), 8)) as executor:
        futures = {}
        for entry in entries:
            per_client = httpx.Client()
            futures[executor.submit(
                rag_answer,
                client=per_client,
                base_url=args.base_url,
                entry=entry,
                id_token=args.id_token,
                require_google=args.require_google,
                mode=args.mode,
                thinking_budget=args.thinking_budget,
                timeout=args.timeout,
            )] = entry.query

        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            question = futures[future]
            status = result["status"]
            hits = result.get("keyword_hits", [])
            cite_val = result.get("citation_validation", {})
            logger.info(
                "q=%r status=%s hits=%s cite_src=%s cite_chunk=%s latency=%sms",
                question,
                status,
                hits,
                cite_val.get("expected_source"),
                cite_val.get("expected_chunk"),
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
        from score_golden_set import print_scores, score_results
        scores = score_results(
            results,
            raw_entries,
            max_latency_ms=args.max_latency_ms,
            max_tokens=args.max_tokens,
        )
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
