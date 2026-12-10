"""Agentic guardrails: rate limiting, token circuit breakers, policy bundles, and runtime PEP."""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import re
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit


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


@dataclass(frozen=True)
class PolicyBundle:
    """Versioned, fail-closed policy-as-code bundle with deterministic SHA-256 hash."""

    version: str = "1.0"
    max_requests_per_window: int = 60
    window_seconds: float = 60.0
    max_tokens_per_request: int = 8000
    max_tokens_per_caller: int = 50000
    enforce_limits: bool = True
    allowed_hosts: Tuple[str, ...] = ()
    blocked_tools: Tuple[str, ...] = ()
    high_risk_tools: Tuple[str, ...] = ()
    high_risk_prefixes: Tuple[str, ...] = ("schema.sql", ".env", ".github/workflows/")
    require_approval_for_tainted: bool = True

    _ALLOWED_KEYS = frozenset(
        {
            "version",
            "max_requests_per_window",
            "window_seconds",
            "max_tokens_per_request",
            "max_tokens_per_caller",
            "enforce_limits",
            "allowed_hosts",
            "blocked_tools",
            "high_risk_tools",
            "high_risk_prefixes",
            "require_approval_for_tainted",
        }
    )

    @property
    def policy_hash(self) -> str:
        """Return deterministic SHA-256 digest of the canonical policy bundle."""
        canonical = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> PolicyBundle:
        """Build a PolicyBundle fail-closed, rejecting unknown or invalid fields."""
        unknown = sorted(set(raw.keys()) - cls._ALLOWED_KEYS)
        if unknown:
            raise ValueError(f"Unknown policy key(s) rejected (fail-closed): {unknown}")
        enforce_limits = raw.get("enforce_limits", True)
        if not isinstance(enforce_limits, bool):
            raise ValueError("Policy field 'enforce_limits' must be a boolean.")
        require_tainted = raw.get("require_approval_for_tainted", True)
        if not isinstance(require_tainted, bool):
            raise ValueError("Policy field 'require_approval_for_tainted' must be a boolean.")
        max_req = int(raw.get("max_requests_per_window", 60))
        win_sec = float(raw.get("window_seconds", 60.0))
        max_tok_req = int(raw.get("max_tokens_per_request", 8000))
        max_tok_cal = int(raw.get("max_tokens_per_caller", 50000))
        if max_req <= 0 or win_sec <= 0 or max_tok_req <= 0 or max_tok_cal <= 0:
            raise ValueError("Policy rate/token limits must be positive.")

        def _str_tuple(val: Any) -> Tuple[str, ...]:
            if val is None:
                return ()
            if not isinstance(val, (list, tuple)):
                raise ValueError("Policy list fields must be arrays.")
            return tuple(str(item).strip() for item in val if str(item).strip())

        return cls(
            version=str(raw.get("version", "1.0")),
            max_requests_per_window=max_req,
            window_seconds=win_sec,
            max_tokens_per_request=max_tok_req,
            max_tokens_per_caller=max_tok_cal,
            enforce_limits=enforce_limits,
            allowed_hosts=_str_tuple(raw.get("allowed_hosts")),
            blocked_tools=_str_tuple(raw.get("blocked_tools")),
            high_risk_tools=_str_tuple(raw.get("high_risk_tools")),
            high_risk_prefixes=_str_tuple(
                raw.get("high_risk_prefixes", ("schema.sql", ".env", ".github/workflows/"))
            ),
            require_approval_for_tainted=require_tainted,
        )

    @classmethod
    def from_file(cls, path: Path | str) -> PolicyBundle:
        """Load and validate a JSON policy bundle from disk."""
        target = Path(path)
        raw_text = target.read_text(encoding="utf-8")
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid policy JSON in '{target}': {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"Policy bundle in '{target}' must be a JSON object.")
        return cls.from_dict(parsed)


class RuntimeToolPEP:
    """Pre/post tool-call Policy Enforcement Point (SSRF, path jail, output DLP)."""

    _METADATA_HOSTS = frozenset(
        {
            "metadata.google.internal",
            "metadata.azure.com",
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
        }
    )
    _TRAVERSAL_RE = re.compile(r"(?i)(?:%2e%2e|%252e%252e|\.\./|\.\.\\)")
    _INVISIBLE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f\u200b-\u200f\ufeff]")
    _EXFIL_LINK_RE = re.compile(
        r"!\[[^\]]*\]\(https?://[^)\s]*\?[^)]*\)|<img[^>]+src=['\"]https?://[^'\"]*\?[^'\"]*['\"][^>]*>",
        re.IGNORECASE,
    )
    _EXTRA_SECRET_PATTERNS = (
        re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
        re.compile(r"(?i)(?:postgres|postgresql|mysql|mongodb|redis)://[a-zA-Z0-9_]+:[^@\s]+@[a-zA-Z0-9_.-]+"),
    )
    _URL_ARG_KEYS = frozenset({"url", "uri", "endpoint", "href", "target_url", "redirect_uri"})
    _PATH_ARG_KEYS = frozenset({"path", "file_path", "output_dir", "target_dir", "csv_file_path"})

    @staticmethod
    def _parse_obfuscated_ip(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        """Parse IPv4/IPv6 literals including bracketed IPv6 and integer/hex/octal IPv4."""
        cleaned = host.strip().strip("[]").split("%", 1)[0].lower()
        if not cleaned:
            return None
        try:
            ip_obj = ipaddress.ip_address(cleaned)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                return ip_obj.ipv4_mapped
            return ip_obj
        except ValueError:
            pass
        if re.fullmatch(r"\d+", cleaned):
            try:
                val = int(cleaned, 10)
                if 0 <= val <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(val)
            except ValueError:
                return None
        if re.fullmatch(r"0x[0-9a-f]+", cleaned):
            try:
                val = int(cleaned, 16)
                if 0 <= val <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(val)
            except ValueError:
                return None
        parts = cleaned.split(".")
        if len(parts) == 4 and all(re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]*|[1-9]\d*)", p) for p in parts):
            try:
                octets = [int(p, 0) for p in parts]
                if all(0 <= o <= 255 for o in octets):
                    return ipaddress.IPv4Address(bytes(octets))
            except ValueError:
                return None
        return None

    @classmethod
    def validate_url(
        cls,
        url: str,
        *,
        allowed_hosts: Sequence[str] | None = None,
        redirect_chain: Sequence[str] | None = None,
    ) -> GuardrailResult:
        """Validate URL and every redirect target against SSRF and unsafe schemes."""
        targets = [url, *(redirect_chain or ())]
        violations: List[str] = []
        norm_allowed = tuple(h.strip().lower() for h in (allowed_hosts or ()) if h and h.strip())

        for candidate in targets:
            raw = (candidate or "").strip()
            if not raw:
                violations.append("Empty URL is not allowed.")
                continue
            if cls._TRAVERSAL_RE.search(raw):
                violations.append(f"Blocked path traversal sequence in URL: '{raw}'.")
                continue
            parsed = urlsplit(raw)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                violations.append(f"Blocked non-HTTP(S) URL scheme '{scheme or 'missing'}'.")
                continue
            if parsed.username or parsed.password:
                violations.append("Blocked URL containing embedded credentials.")
                continue
            host = (parsed.hostname or "").strip().strip("[]").lower()
            if not host:
                violations.append("Blocked URL missing hostname.")
                continue
            if host in cls._METADATA_HOSTS or host == "localhost" or host.endswith((".local", ".internal")):
                violations.append(f"Blocked internal/metadata SSRF host '{host}'.")
                continue
            ip_obj = cls._parse_obfuscated_ip(host)
            if ip_obj is not None and (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                violations.append(f"Blocked non-public IP literal '{host}' ({ip_obj}).")
                continue
            if norm_allowed and not any(host == a or host.endswith(f".{a}") for a in norm_allowed):
                violations.append(f"Host '{host}' is not in allowed_hosts.")

        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated {len(targets)} URL(s): {len(violations)} violation(s).",
        )

    @classmethod
    def validate_path(
        cls,
        path: str | Path,
        *,
        workspace_root: str | Path | None = None,
    ) -> GuardrailResult:
        """Canonicalize a path and block traversal or workspace-jail escapes."""
        raw = str(path or "")
        decoded = unquote(raw)
        if not raw or "\x00" in raw or "\x00" in decoded:
            return GuardrailResult(passed=False, violations=["Invalid empty or NUL-byte path."], audit_summary="Path rejected.")
        if cls._TRAVERSAL_RE.search(raw) or ".." in Path(decoded.replace("\\", "/")).parts:
            return GuardrailResult(
                passed=False,
                violations=[f"Blocked path traversal in '{raw}'."],
                audit_summary="Path traversal rejected.",
            )
        if workspace_root is not None:
            root = Path(workspace_root).resolve()
            candidate_raw = Path(decoded)
            resolved = (candidate_raw if candidate_raw.is_absolute() else (root / candidate_raw)).resolve()
            if not resolved.is_relative_to(root):
                return GuardrailResult(
                    passed=False,
                    violations=[f"Path '{raw}' escapes workspace root '{root}'."],
                    audit_summary="Workspace jail violation.",
                )
        return GuardrailResult(passed=True, violations=[], audit_summary="Path verified.")

    @classmethod
    def sanitize_output(cls, text: str) -> Tuple[str, List[str]]:
        """Strip invisible Unicode tags, redact secrets, and neutralize exfil links."""
        if not text:
            return "", []
        findings: List[str] = []
        cleaned = cls._INVISIBLE_TAG_RE.sub("", text)
        if cleaned != text:
            findings.append("Stripped invisible Unicode smuggling characters.")

        for pattern in (*StaticPolicyScanner.SECRET_PATTERNS, *cls._EXTRA_SECRET_PATTERNS):
            if pattern.search(cleaned):
                cleaned = pattern.sub("[REDACTED:SECRET]", cleaned)
                findings.append("Redacted potential secret from tool output.")

        if cls._EXFIL_LINK_RE.search(cleaned):
            cleaned = cls._EXFIL_LINK_RE.sub("[BLOCKED_EXFILTRATION_LINK]", cleaned)
            findings.append("Neutralized markdown/HTML exfiltration link.")

        return cleaned, findings

    @classmethod
    def pre_tool_call(
        cls,
        tool_name: str,
        args: Mapping[str, Any],
        *,
        policy: Optional[PolicyBundle] = None,
        workspace_root: str | Path | None = None,
    ) -> GuardrailResult:
        """Enforce tool allowlist/denylist, URL SSRF rules, and path boundaries before execution."""
        violations: List[str] = []
        if policy and tool_name in policy.blocked_tools:
            violations.append(f"Tool '{tool_name}' is blocked by PolicyBundle.")

        allowed_hosts = policy.allowed_hosts if policy else ()

        def _walk(key_hint: str, val: Any) -> None:
            if isinstance(val, Mapping):
                for k, v in val.items():
                    _walk(str(k).lower(), v)
                return
            if isinstance(val, (list, tuple)):
                for item in val:
                    _walk(key_hint, item)
                return
            if not isinstance(val, str):
                return
            lower_val = val.strip().lower()
            if key_hint in cls._URL_ARG_KEYS or re.match(r"^(?:https?|ftp|file|gopher|dict|ldap|ldaps)://", lower_val):
                res = cls.validate_url(val, allowed_hosts=allowed_hosts or None)
                violations.extend(res.violations)
            elif key_hint in cls._PATH_ARG_KEYS:
                res = cls.validate_path(val, workspace_root=workspace_root)
                violations.extend(res.violations)

        _walk("", args)
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Pre-tool PEP '{tool_name}': {len(violations)} violation(s).",
        )

    @classmethod
    def post_tool_call(cls, tool_name: str, output: str) -> Tuple[str, GuardrailResult]:
        """Sanitize tool output before returning it to the LLM or UI."""
        sanitized, findings = cls.sanitize_output(output)
        return sanitized, GuardrailResult(
            passed=True,
            violations=findings,
            audit_summary=f"Post-tool PEP '{tool_name}': {len(findings)} sanitization action(s).",
        )
