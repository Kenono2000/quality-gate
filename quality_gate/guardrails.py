"""Agentic guardrails: rate limiting, token circuit breakers, and AST checks."""

from __future__ import annotations

import ast
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class GuardrailResult:
    """Outcome of a guardrail check."""

    passed: bool
    violations: List[str] = field(default_factory=list)
    audit_summary: str = ""


class SlidingWindowRateLimiter:
    """Deterministic per-caller sliding-window rate limiter."""

    def __init__(self, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._windows: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def allow_request(
        self,
        caller_id: str,
        now: Optional[float] = None,
    ) -> Tuple[bool, int, float]:
        """Return `(allowed, remaining_requests, retry_after_seconds)`."""
        ts = now if now is not None else time.monotonic()
        key = (caller_id or "anonymous").strip() or "anonymous"
        with self._lock:
            bucket = self._windows.setdefault(key, deque())
            cutoff = ts - self.window_seconds

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(0.0, round(self.window_seconds - (ts - bucket[0]), 2))
                return False, 0, retry_after

            bucket.append(ts)
            remaining = max(0, self.max_requests - len(bucket))
            return True, remaining, 0.0

    def reset(self, caller_id: Optional[str] = None) -> None:
        with self._lock:
            if caller_id is None:
                self._windows.clear()
            else:
                self._windows.pop(caller_id, None)


class TokenCircuitBreaker:
    """Request-level and cumulative token budget circuit breaker."""

    def __init__(
        self,
        max_tokens_per_request: int = 8000,
        max_tokens_per_caller: int = 50000,
        enforce_limit: bool = True,
    ) -> None:
        self.max_tokens_per_request = max_tokens_per_request
        self.max_tokens_per_caller = max_tokens_per_caller
        self.enforce_limit = enforce_limit
        self._consumed: Dict[str, int] = {}
        self._blocked: Dict[str, bool] = {}
        self._lock = threading.Lock()

    @staticmethod
    def estimate_tokens(text: str) -> int:
        if not text:
            return 0
        return max(len(text.split()), (len(text) + 3) // 4)

    def set_blocked(self, caller_key: str, blocked: bool = True) -> None:
        key = (caller_key or "anonymous").strip() or "anonymous"
        with self._lock:
            self._blocked[key] = blocked

    def consume(self, caller_key: str, tokens: int) -> GuardrailResult:
        """Record token usage and enforce per-request and cumulative budgets."""
        key = (caller_key or "anonymous").strip() or "anonymous"
        with self._lock:
            if self._blocked.get(key, False):
                return GuardrailResult(
                    passed=False,
                    violations=[f"Caller '{key}' is blocked by emergency kill-switch."],
                    audit_summary="Blocked by kill-switch.",
                )

            violations: List[str] = []
            if tokens > self.max_tokens_per_request:
                violations.append(
                    f"Request tokens ({tokens}) exceed per-request limit "
                    f"({self.max_tokens_per_request})."
                )

            projected = self._consumed.get(key, 0) + max(0, tokens)
            if projected > self.max_tokens_per_caller:
                violations.append(
                    f"Cumulative tokens ({projected}) exceed caller limit "
                    f"({self.max_tokens_per_caller})."
                )

            if violations and self.enforce_limit:
                return GuardrailResult(
                    passed=False,
                    violations=violations,
                    audit_summary="Token circuit breaker tripped.",
                )

            self._consumed[key] = projected
            return GuardrailResult(
                passed=True,
                violations=violations,
                audit_summary=f"Consumed {tokens} tokens (total={projected}).",
            )


class StaticPolicyScanner:
    """AST-based Python security scanner and secret pattern detector."""

    DANGEROUS_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
    SECRET_PATTERNS = (
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    )

    def scan_python(self, source: str, filename: str = "<string>") -> GuardrailResult:
        """Scan Python source for dangerous AST constructs and hardcoded secrets."""
        violations: List[str] = []

        for pattern in self.SECRET_PATTERNS:
            if pattern.search(source):
                violations.append(f"{filename}: Potential hardcoded secret detected.")

        try:
            tree = ast.parse(source, filename=filename)
        except SyntaxError as exc:
            return GuardrailResult(
                passed=False,
                violations=[f"{filename}:{exc.lineno}: SyntaxError: {exc.msg}"],
                audit_summary="AST parse failed.",
            )

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Name)
                    and node.func.id in self.DANGEROUS_CALLS
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        f"Forbidden call '{node.func.id}()'."
                    )
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "system"
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        "Forbidden attribute call '.system()'."
                    )
                elif (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in ("pickle", "dill")
                    and node.func.attr in ("load", "loads")
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        f"Unsafe deserialization '{node.func.value.id}.{node.func.attr}()'."
                    )
                elif (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "torch"
                    and node.func.attr == "load"
                    and not any(
                        kw.arg == "weights_only"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                        for kw in node.keywords
                    )
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        "Unsafe 'torch.load()' without weights_only=True."
                    )
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        violations.append(
                            f"{filename}:{node.lineno}: "
                            "Forbidden 'shell=True' execution."
                        )

        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Scanned {filename}: {len(violations)} violation(s).",
        )
