"""Agentic guardrails: rate limiting, token circuit breakers, policy bundles, and runtime PEP."""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import os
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
    BUILTIN_DANGEROUS_CALLS = frozenset(f"builtins.{name}" for name in DANGEROUS_CALLS)
    DANGEROUS_ATTRS = frozenset({"system", "popen"})
    YAML_UNSAFE = frozenset({"yaml.load", "yaml.unsafe_load"})
    PICKLE_LOADS = frozenset({"pickle.load", "pickle.loads", "dill.load", "dill.loads"})
    PROMPT_LOADER_NAMES = frozenset({"load_prompt", "load_prompt_from_config"})
    SECRET_PATTERNS = (
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    )

    @staticmethod
    def _collect_aliases(tree: ast.AST) -> Dict[str, str]:
        """Map local import names to their fully-qualified module paths."""
        aliases: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        aliases[alias.asname] = alias.name
                    else:
                        root = alias.name.split(".")[0]
                        aliases[root] = root
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    aliases[local] = f"{module}.{alias.name}" if module else alias.name
        return aliases

    @staticmethod
    def _has_safe_loader(call: ast.Call) -> bool:
        return any(
            kw.arg == "Loader"
            and (
                (isinstance(kw.value, ast.Name) and kw.value.id in ("SafeLoader", "CSafeLoader"))
                or (
                    isinstance(kw.value, ast.Attribute)
                    and kw.value.attr in ("SafeLoader", "CSafeLoader")
                )
            )
            for kw in call.keywords
        )

    def scan_python(
        self, source: str, filename: str = "<string>", *, check_secrets: bool = True
    ) -> GuardrailResult:
        """Scan Python source for dangerous AST constructs and hardcoded secrets.

        Imports are tracked so aliased calls (``from os import system``,
        ``import yaml as y``, ``from pickle import loads as ploads``) are still
        resolved to their fully-qualified targets before matching.
        """
        violations: List[str] = []

        if check_secrets:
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

        # Fast path: files with neither 'import' nor '(' cannot contain Import,
        # ImportFrom, or Call nodes; skip the expensive ast.walk() traversal.
        if "import" not in source and "(" not in source:
            return GuardrailResult(
                passed=len(violations) == 0,
                violations=violations,
                audit_summary=f"Scanned {filename}: {len(violations)} violation(s).",
            )

        # Single AST traversal: collect import aliases/violations and buffer Call nodes.
        aliases: Dict[str, str] = {}
        calls: List[ast.Call] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        aliases[alias.asname] = alias.name
                    else:
                        root = alias.name.split(".")[0]
                        aliases[root] = root
                    if alias.name == "orjson" or alias.name.startswith("orjson."):
                        violations.append(
                            f"{filename}:{node.lineno}: "
                            "Blocked unpatched 'orjson' import (CVE-2026-120505/CVE-2026-120506); "
                            "use stdlib json, pydantic_core, or meteorjson."
                        )
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    aliases[local] = f"{module}.{alias.name}" if module else alias.name
                if module == "orjson" or module.startswith("orjson."):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        "Blocked unpatched 'orjson' import (CVE-2026-120505/CVE-2026-120506); "
                        "use stdlib json, pydantic_core, or meteorjson."
                    )
                elif module == "langchain_core.prompts.loading" or module.startswith(
                    "langchain_core.prompts.loading."
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        "Blocked legacy 'langchain_core.prompts.loading' import (CVE-2026-34070)."
                    )
            elif isinstance(node, ast.Call):
                calls.append(node)

        def resolve(node: ast.AST | None) -> str:
            if isinstance(node, ast.Name):
                return aliases.get(node.id, node.id)
            if isinstance(node, ast.Attribute):
                base = resolve(node.value)
                return f"{base}.{node.attr}" if base else node.attr
            return ""

        dangerous = self.DANGEROUS_CALLS
        builtin_dangerous = self.BUILTIN_DANGEROUS_CALLS
        dangerous_attrs = self.DANGEROUS_ATTRS
        yaml_unsafe = self.YAML_UNSAFE
        pickle_loads = self.PICKLE_LOADS
        prompt_loaders = self.PROMPT_LOADER_NAMES

        for node in calls:
            full = resolve(node.func)
            last = full.rsplit(".", 1)[-1] if full else ""
            if isinstance(node.func, ast.Name) and (full in dangerous or full in builtin_dangerous):
                violations.append(
                    f"{filename}:{node.lineno}: "
                    f"Forbidden call '{last}()'."
                )
            elif last in dangerous_attrs and "." in full:
                violations.append(
                    f"{filename}:{node.lineno}: "
                    f"Forbidden attribute call '.{last}()'."
                )
            elif full in yaml_unsafe:
                if not (full == "yaml.load" and self._has_safe_loader(node)):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        f"Unsafe YAML deserialization '{full}()' without SafeLoader."
                    )
            elif full in pickle_loads:
                violations.append(
                    f"{filename}:{node.lineno}: "
                    f"Unsafe deserialization '{full}()'."
                )
            elif full == "torch.load":
                if not any(
                    kw.arg == "weights_only"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        "Unsafe 'torch.load()' without weights_only=True."
                    )
            elif last in prompt_loaders and (
                full == last or full.startswith("langchain_core.prompts.loading")
            ):
                violations.append(
                    f"{filename}:{node.lineno}: "
                    f"Blocked legacy LangChain prompt loader '{last}()' (CVE-2026-34070)."
                )
            for kw in node.keywords:
                if (
                    kw.arg == "allowed_objects"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value == "all"
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        "Blocked unsafe LangChain deserialization 'allowed_objects=\"all\"' (CVE-2026-44843)."
                    )
                elif (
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


class DependencySupplyChainScanner:
    """Scans manifests and lockfiles for compromised or unpatched AI/agent packages."""

    _COMPROMISED_VERSIONS: Dict[str, Tuple[frozenset[str], str]] = {
        "zotero-mcp-server": (
            frozenset({"0.18.1", "0.18.2"}),
            "Compromised PyPI MCP release (Dec 10, 2026 dropper); pin <=0.18.0 or remove.",
        ),
    }
    _VULNERABLE_RANGES: Dict[str, Tuple[Tuple[int, ...], Tuple[int, ...], str]] = {
        "genai-toolbox": (
            (0, 26, 0),
            (1, 14, 0),
            "CVE-2026-115487: unauthenticated privileged MCP tool execution via Authorized()/UseClientOAuth override; upgrade >=1.14.1.",
        ),
        "langgraph-api": (
            (0, 0, 0),
            (0, 9, 999),
            "CVE-2026-55235 / CVE-2026-55236: relative webhook loopback auth bypass & incomplete assistant auth; upgrade >=0.10.0.",
        ),
        "langgraph": (
            (0, 0, 0),
            (1, 2, 4),
            "CVE-2026-14742: weak hash algorithm in task result cache `_freeze`; upgrade >=1.2.5.",
        ),
        "langchain-text-splitters": (
            (0, 0, 0),
            (1, 1, 1),
            "CVE-2026-41481; upgrade >=1.1.2.",
        ),
        "langgraph-cli": (
            (0, 4, 15),
            (0, 4, 32),
            "CVE-2026-115885: CLI token leak via verbose logging; upgrade outside 0.4.15-0.4.32 or remove.",
        ),
        "open": (
            (7, 2, 0),
            (11, 0, 0),
            "CVE-2026-119025: Windows/WSL URL launcher subexpression injection; upgrade >11.0.0.",
        ),
        "mcp-python-interpreter": (
            (1, 2, 4),
            (1, 2, 5),
            "CVE-2026-155815: unauthenticated HTTP RCE; upgrade >=1.2.6 or remove.",
        ),
        "cli-mcp-server": (
            (0, 0, 0),
            (0, 2, 5),
            "CVE-2026-155816 / CVE-2026-25871: sibling-prefix path escape; upgrade >0.2.5.",
        ),
        "langgraph-checkpoint-postgres": (
            (0, 0, 0),
            (3, 1, 2),
            "CVE-2026-115883: dotted namespace crossover; upgrade >=3.1.3.",
        ),
        "mcp-atlassian": (
            (0, 0, 0),
            (0, 24, 8),
            "CVE-2026-152979 / CVE-2026-152952 / CVE-2026-145476: SSE auth bypass, SSRF, JQLi; upgrade >=0.24.9.",
        ),
        "one-mcp": (
            (0, 0, 0),
            (1, 0, 13),
            "CVE-2026-159135: installed-tool credential disclosure; upgrade >1.0.13.",
        ),
        "mcp-memory-service": (
            (0, 0, 0),
            (12, 5, 999),
            "CVE-2026-157289: loopback HTTP/SSE CSRF; upgrade >=12.6.0.",
        ),
        "mongodb-mcp-server": (
            (3, 0, 0),
            (3, 5, 999),
            "CVE-2026-159017: multi-user export disclosure; upgrade >3.5.999.",
        ),
        "future-agi": (
            (0, 0, 0),
            (1, 63, 999),
            "CVE-2026-160107: OAuth callback reflected XSS; upgrade >=1.64.0.",
        ),
        "emcp-tools": (
            (0, 0, 0),
            (3, 23, 4),
            "CVE-2026-160407: leading-whitespace protected-meta auth bypass; upgrade >=3.23.5.",
        ),
        "emcp-lite": (
            (0, 0, 0),
            (1, 0, 19),
            "CVE-2026-160407: leading-whitespace protected-meta auth bypass; upgrade >=1.0.20.",
        ),
        "mcp-for-stata": (
            (0, 0, 0),
            (1, 22, 0),
            "CVE-2026-159269: Windows subprocess dofile_path OS command injection; upgrade >1.22.0.",
        ),
        "ai-workflow-automation-ai-agent-hub": (
            (0, 0, 0),
            (2, 0, 9),
            "CVE-2026-159313: AtlasAiDev MCP Server stored XSS; upgrade >=2.0.10.",
        ),
        "mcp-shell": (
            (0, 0, 0),
            (0, 5, 999),
            "CVE-2026-55581: OS command injection (CVSS 8.4); upgrade >=0.6.0.",
        ),
        "lm-studio": (
            (0, 0, 0),
            (0, 3, 999),
            "CVE-2026-133995: MCP schema code-injection RCE (CVSS 9.8); upgrade or disable untrusted MCP schemas.",
        ),
        "f5-ai-guardrails": (
            (0, 0, 0),
            (1, 0, 999),
            "CVE-2026-144435: SSRF vulnerability in AI Guardrails client; upgrade or enforce RuntimeToolPEP.validate_url().",
        ),
        "litellm": (
            (0, 0, 0),
            (1, 61, 999),
            "CVE-2026-145672 / CVE-2026-136535: supply-chain & auth advisories; upgrade >=1.62.0.",
        ),
    }
    _UV_BLOCK_RE = re.compile(
        r'\[\[package\]\]\s+name\s*=\s*"([^"]+)"\s+version\s*=\s*"([^"]+)"',
        re.MULTILINE,
    )
    _REQ_LINE_RE = re.compile(
        r"^\s*([A-Za-z0-9_.-]+)(?:\s*(==|<=|>=|~=|<|>)\s*([A-Za-z0-9_.+-]+))?"
    )
    _BLOCKED_SPEC_RE = re.compile(
        r"^\s*([A-Za-z0-9_.-]+)\s*(?:(==|<=|>=|~=|<|>)\s*([A-Za-z0-9_.+-]+))?\s*$"
    )

    @staticmethod
    def _parse_version_tuple(version: str) -> Tuple[int, ...]:
        parts: List[int] = []
        for token in version.split("."):
            digits = re.match(r"^\d+", token)
            if not digits:
                break
            parts.append(int(digits.group(0)))
        return tuple(parts)

    @classmethod
    def _check_package(cls, name: str, version: str | None, source: str) -> Optional[str]:
        norm = name.strip().lower().replace("_", "-")
        if norm == "orjson":
            if not version or cls._parse_version_tuple(version) <= (3, 13, 0):
                ver_label = version or "unpinned"
                return (
                    f"{source}: Unpatched vulnerable 'orjson' ({ver_label}) "
                    "(CVE-2026-120505/CVE-2026-120506); remove or migrate to json/pydantic_core/meteorjson."
                )
        if norm in cls._COMPROMISED_VERSIONS and version:
            bad_vers, reason = cls._COMPROMISED_VERSIONS[norm]
            if version.strip() in bad_vers:
                return f"{source}: Compromised package '{norm}=={version}': {reason}"
        if norm in cls._VULNERABLE_RANGES and version:
            min_v, max_v, reason = cls._VULNERABLE_RANGES[norm]
            parsed_v = cls._parse_version_tuple(version)
            if parsed_v and min_v <= parsed_v <= max_v:
                return f"{source}: Vulnerable package '{norm}=={version}': {reason}"
        return None

    @classmethod
    def _parse_blocked_spec(cls, spec: str) -> Tuple[str, Optional[str], Optional[str]]:
        match = cls._BLOCKED_SPEC_RE.match(str(spec or ""))
        if not match:
            return "", None, None
        name = match.group(1).strip().lower().replace("_", "-")
        return name, match.group(2), match.group(3)

    @classmethod
    def _check_blocked_spec(
        cls,
        name: str,
        version: str | None,
        source: str,
        spec: str,
    ) -> Optional[str]:
        """Return a violation when a package matches a PolicyBundle.blocked_packages entry."""
        spec_name, op, spec_version = cls._parse_blocked_spec(spec)
        norm = name.strip().lower().replace("_", "-")
        if not spec_name or norm != spec_name:
            return None
        if op is None:
            return f"{source}: Package '{norm}' is blocked by policy '{spec}'."
        if version is None:
            return (
                f"{source}: Unpinned package '{norm}' cannot be verified against "
                f"policy block '{spec}' (deny-by-default)."
            )
        parsed = cls._parse_version_tuple(version)
        target = cls._parse_version_tuple(spec_version or "")
        if not parsed or not target:
            return None
        if op == "==":
            matched = parsed == target
        elif op == "<=":
            matched = parsed <= target
        elif op == ">=":
            matched = parsed >= target
        elif op == "<":
            matched = parsed < target
        elif op == ">":
            matched = parsed > target
        elif op == "~=":
            matched = parsed >= target and parsed[: max(1, len(target) - 1)] == target[: max(1, len(target) - 1)]
        else:
            matched = True
        if not matched:
            return None
        return f"{source}: Package '{norm}=={version}' is blocked by policy '{spec}'."

    @classmethod
    def _package_violations(
        cls,
        name: str,
        version: str | None,
        source: str,
        *,
        blocked_packages: Sequence[str] = (),
        deny_by_default: bool = True,
    ) -> List[str]:
        violations: List[str] = []
        if deny_by_default:
            builtin = cls._check_package(name, version, source)
            if builtin:
                violations.append(builtin)
        for spec in blocked_packages:
            policy_msg = cls._check_blocked_spec(name, version, source, spec)
            if policy_msg and policy_msg not in violations:
                violations.append(policy_msg)
        return violations

    # --- Immutable-ref doctrine (v0.2.1) ------------------------------------
    # VCS dependencies must resolve to fixed commits (40-hex SHA) or release
    # tags. Branch-tracking refs and ref-less URLs make installs non-reproducible
    # and enable silent upstream substitution at any future resolution step.
    _MOVING_BRANCH_REFS = frozenset(
        {
            "main",
            "master",
            "heads/main",
            "heads/master",
            "head",
            "develop",
            "dev",
            "stable",
            "release",
            "latest",
        }
    )
    _GIT_VCS_URL_RE = re.compile(r"(?:git\+)?(?:https?|ssh)://[^\s'\"()<>\[\],;]+")

    @classmethod
    def _floating_ref_violations(cls, raw_line: str, source: str) -> List[str]:
        """Return a violation when a manifest line installs from a moving VCS ref.

        Conservative detection contract: only ``git+``-prefixed URLs or URLs
        carrying a ``.git`` marker count as VCS dependencies, so homepage and
        PyPI links are never flagged. The ref is the text after the ``@``
        following the final ``.git`` occurrence (ssh userinfo such as
        ``git@host`` therefore cannot masquerade as a ref). A missing ref, or
        one listed in ``_MOVING_BRANCH_REFS`` (case-insensitive), is flagged;
        commit SHAs, version tags, and any other pinned value pass by design.
        Known limitation: bare ``ssh`` URLs without a ``.git`` marker may evade
        detection - prefer ``git+https`` forms or include the suffix.
        """
        line = raw_line.split("#", 1)[0]
        violations: List[str] = []
        for match in cls._GIT_VCS_URL_RE.finditer(line):
            url = match.group(0)
            if not url.startswith("git+") and ".git" not in url.lower():
                continue  # ambiguous plain URL - not provably a VCS dependency
            git_idx = url.rfind(".git")
            if git_idx != -1:
                tail = url[git_idx + len(".git") :]
                ref = tail[1:] if tail.startswith("@") else ""
            else:
                _body, sep, ref = url.rpartition("@")
                ref = ref if sep else ""
            normalized = re.sub(r"""^['\"(),;]+|['\"(),;]+$""", "", ref).lower()
            if not normalized:
                violations.append(
                    f"{source}: VCS dependency installs from no explicit ref "
                    f"(tracks the default branch): '{url}'. Pin an immutable "
                    "40-hex commit SHA or a release tag."
                )
            elif normalized in cls._MOVING_BRANCH_REFS:
                violations.append(
                    f"{source}: VCS dependency tracks moving branch ref "
                    f"'{ref}': '{url}'. Replace with an immutable 40-hex commit "
                    "SHA or a tagged release (supply-chain substitution risk)."
                )
        return violations

    @classmethod
    def _uv_lock_moving_branch_violations(cls, content: str, filename: str) -> List[str]:
        """Flag uv-lock git-source stanzas pinned to moving branch names.

        Matches ``branch = "<moving>"`` assignments anywhere in a line (inline
        ``source = { git = ..., branch = ... }`` tables or standalone keys).
        Commit ``rev``/``tag`` pins pass.
        """
        violations: List[str] = []
        pattern = re.compile(
            r"""\bbranch\s*=\s*["'](main|master|HEAD|develop|dev|stable|release|latest)["']""",
            re.IGNORECASE,
        )
        for match in pattern.finditer(content):
            line_no = content.count("\n", 0, match.start()) + 1
            violations.append(
                f"{filename}:{line_no}: lockfile git source tracks moving branch "
                f"'{match.group(1)}'. Re-resolve against an immutable commit rev."
            )
        return violations

    @classmethod
    def scan_manifest(
        cls,
        content: str,
        filename: str = "requirements.txt",
        *,
        blocked_packages: Sequence[str] = (),
        deny_by_default: bool = True,
    ) -> GuardrailResult:
        """Inspect uv.lock, requirements*.txt, or pyproject.toml for vulnerable/compromised packages.

        When ``deny_by_default`` is False, the built-in compromised/vulnerable list is
        disabled and only explicit ``blocked_packages`` policy entries are enforced.
        """
        violations: List[str] = []
        if not content:
            return GuardrailResult(passed=True, violations=[], audit_summary=f"Scanned {filename}: 0 violation(s).")

        if filename.endswith("uv.lock"):
            for pkg, ver in cls._UV_BLOCK_RE.findall(content):
                violations.extend(
                    cls._package_violations(
                        pkg,
                        ver,
                        filename,
                        blocked_packages=blocked_packages,
                        deny_by_default=deny_by_default,
                    )
                )
        else:
            for idx, raw_line in enumerate(content.splitlines(), start=1):
                line = raw_line.split("#", 1)[0].strip()
                if not line or line.startswith(("-", "[", "{")) or ('"' in line or "'" in line):
                    # Also catch pyproject dependency strings like 'dependencies = ["orjson==3.13.0", "langgraph==1.2.4"]'
                    quoted_matches = list(
                        re.finditer(
                            r'["\']([A-Za-z0-9_.-]+)\s*(?:(==|<=|>=|~=|<|>)\s*([A-Za-z0-9_.+-]+))?["\']',
                            line,
                        )
                    )
                    if not quoted_matches:
                        continue
                    for quoted in quoted_matches:
                        pkg, _op, ver = quoted.group(1), quoted.group(2), quoted.group(3)
                        violations.extend(
                            cls._package_violations(
                                pkg,
                                ver,
                                f"{filename}:{idx}",
                                blocked_packages=blocked_packages,
                                deny_by_default=deny_by_default,
                            )
                        )
                    continue
                match = cls._REQ_LINE_RE.match(line)
                if not match:
                    continue
                pkg, _op, ver = match.group(1), match.group(2), match.group(3)
                violations.extend(
                    cls._package_violations(
                        pkg,
                        ver,
                        f"{filename}:{idx}",
                        blocked_packages=blocked_packages,
                        deny_by_default=deny_by_default,
                    )
                )

        # v0.2.1 immutable-ref doctrine: flag moving/unpinned VCS sources so
        # DEP-SEC-001 blocking findings propagate to hooks, CI, and SARIF via
        # the single pipeline wrapper - no consumer-side wiring required.
        if filename.endswith("uv.lock"):
            violations.extend(cls._uv_lock_moving_branch_violations(content, filename))
        else:
            for idx, raw_line in enumerate(content.splitlines(), start=1):
                violations.extend(cls._floating_ref_violations(raw_line, f"{filename}:{idx}"))

        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Scanned {filename}: {len(violations)} supply-chain violation(s).",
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
    blocked_packages: Tuple[str, ...] = ()
    high_risk_tools: Tuple[str, ...] = ()
    high_risk_prefixes: Tuple[str, ...] = ("schema.sql", ".env", ".github/workflows/")
    require_approval_for_tainted: bool = True
    deny_by_default: bool = True
    allowed_models: Tuple[str, ...] = ()
    blocked_models: Tuple[str, ...] = ()
    allow_fallback_models: Tuple[str, ...] = ()
    min_model_release_age_days: int = 0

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
            "blocked_packages",
            "high_risk_tools",
            "high_risk_prefixes",
            "require_approval_for_tainted",
            "deny_by_default",
            "allowed_models",
            "blocked_models",
            "allow_fallback_models",
            "min_model_release_age_days",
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
        deny_by_default = raw.get("deny_by_default", True)
        if not isinstance(deny_by_default, bool):
            raise ValueError("Policy field 'deny_by_default' must be a boolean.")
        def _strict_int(key: str, default: int) -> int:
            val = raw.get(key, default)
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError(f"Policy field '{key}' must be an integer.")
            return val

        def _strict_float(key: str, default: float) -> float:
            val = raw.get(key, default)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"Policy field '{key}' must be a number.")
            return float(val)

        max_req = _strict_int("max_requests_per_window", 60)
        win_sec = _strict_float("window_seconds", 60.0)
        max_tok_req = _strict_int("max_tokens_per_request", 8000)
        max_tok_cal = _strict_int("max_tokens_per_caller", 50000)
        min_model_age = _strict_int("min_model_release_age_days", 0)
        if max_req <= 0 or win_sec <= 0 or max_tok_req <= 0 or max_tok_cal <= 0:
            raise ValueError("Policy rate/token limits must be positive.")
        if min_model_age < 0:
            raise ValueError("Policy field 'min_model_release_age_days' must be non-negative.")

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
            blocked_packages=_str_tuple(raw.get("blocked_packages")),
            high_risk_tools=_str_tuple(raw.get("high_risk_tools")),
            high_risk_prefixes=_str_tuple(
                raw.get("high_risk_prefixes", ("schema.sql", ".env", ".github/workflows/"))
            ),
            require_approval_for_tainted=require_tainted,
            deny_by_default=deny_by_default,
            allowed_models=_str_tuple(raw.get("allowed_models")),
            blocked_models=_str_tuple(raw.get("blocked_models")),
            allow_fallback_models=_str_tuple(raw.get("allow_fallback_models")),
            min_model_release_age_days=min_model_age,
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
    _PUBLIC_RELAY_HOSTS = frozenset(
        {
            "httpbin.org",
            "webhook.site",
            "interact.sh",
            "oast.fun",
            "bit.ly",
            "tinyurl.com",
            "ngrok.io",
            "ngrok-free.app",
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
    _URL_ARG_KEYS = frozenset(
        {"url", "uri", "endpoint", "href", "target_url", "redirect_uri", "webhook", "callback_url", "base_url"}
    )
    _PATH_ARG_KEYS = frozenset({"path", "file_path", "output_dir", "target_dir", "csv_file_path"})
    _SHELL_ARG_KEYS = frozenset({"command", "cmd", "shell_command", "script"})
    _SHELL_PARAM_TRANSFORM_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*@[A-Za-z]\}")
    _SHELL_CMD_SUB_RE = re.compile(r"\$\([^)]+\)|`[^`]+`")
    _SHELL_CHAIN_EXEC_RE = re.compile(
        r"(?:;|&&|\|\||\|)\s*(?:sh|bash|dash|zsh|pwsh|powershell|cmd|python|curl|wget|nc)\b",
        re.IGNORECASE,
    )
    _STDIO_SHELL_EXECUTABLES = frozenset(
        {"sh", "bash", "dash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "wsl", "wsl.exe"}
    )
    _STDIO_INLINE_EVAL_FLAGS = frozenset({"-c", "-e", "--eval", "/c", "/k", "-command", "-encodedcommand", "-enc"})
    _INVISIBLE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\U000e0000-\U000e007f\u200b-\u200f\ufeff]")
    _OPAQUE_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{64,}={0,2}|[0-9a-fA-F]{64,})(?![A-Za-z0-9+/=_-])")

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
        deny_unallowlisted_egress: bool = False,
        allow_allowlisted_internal: bool = False,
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
            is_exact_allowlisted_internal = (
                allow_allowlisted_internal
                and host in norm_allowed
                and host.endswith((".local", ".internal"))
            )
            if (
                host in cls._METADATA_HOSTS
                or host == "localhost"
                or (host.endswith((".local", ".internal")) and not is_exact_allowlisted_internal)
            ):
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
            if norm_allowed:
                if not any(host == a or host.endswith(f".{a}") for a in norm_allowed):
                    violations.append(f"Host '{host}' is not in allowed_hosts.")
            elif deny_unallowlisted_egress:
                violations.append(
                    f"Blocked unallowlisted public egress host '{host}' (deny_by_default=True with empty allowed_hosts)."
                )
            elif any(host == r or host.endswith(f".{r}") for r in cls._PUBLIC_RELAY_HOSTS):
                violations.append(
                    f"Blocked public egress relay/sandbox-escape host '{host}' (requires explicit allowed_hosts)."
                )

        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated {len(targets)} URL(s): {len(violations)} violation(s).",
        )

    _RESOURCE_METADATA_RE = re.compile(
        r'resource_metadata\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([^\s,;]+))',
        re.IGNORECASE,
    )

    @classmethod
    def validate_resource_metadata_header(
        cls,
        header_value: str,
        *,
        allowed_hosts: Sequence[str] | None = None,
        deny_unallowlisted_egress: bool = True,
    ) -> GuardrailResult:
        """Validate WWW-Authenticate resource_metadata URLs against SSRF (CVE-2026-51994)."""
        matches = cls._RESOURCE_METADATA_RE.findall(str(header_value or ""))
        urls = [next((g for g in m if g), "") for m in matches]
        if not urls:
            return GuardrailResult(
                passed=True,
                violations=[],
                audit_summary="No resource_metadata URL found in WWW-Authenticate header.",
            )
        all_violations: List[str] = []
        for url in urls:
            res = cls.validate_url(
                url,
                allowed_hosts=allowed_hosts,
                deny_unallowlisted_egress=deny_unallowlisted_egress,
            )
            if not res.passed:
                all_violations.extend(
                    f"[CVE-2026-51994] resource_metadata SSRF blocked: {v}" for v in res.violations
                )
        return GuardrailResult(
            passed=len(all_violations) == 0,
            violations=all_violations,
            audit_summary=f"Validated {len(urls)} resource_metadata URL(s): {len(all_violations)} violation(s).",
        )

    # Canonicalization for authorization checks (CVE-2026-160407 class): strip
    # surrounding whitespace and C0/DEL control padding so values like " .env"
    # or "\tconfig" cannot slip past prefix/denylist comparisons that run on
    # the raw string. Authorization inspects the canonical form; original
    # values are never mutated in place.
    _CONTROL_PADDING_RE = re.compile(r"^[\s\x00-\x1f\x7f]+|[\s\x00-\x1f\x7f]+$")

    @classmethod
    def _canonical_for_authorization(cls, value: str) -> str:
        """Return ``value`` stripped of leading/trailing whitespace/control padding."""
        return cls._CONTROL_PADDING_RE.sub("", str(value or ""))

    @classmethod
    def validate_path(
        cls,
        path: str | Path,
        *,
        workspace_root: str | Path | None = None,
    ) -> GuardrailResult:
        """Canonicalize a path and block traversal or workspace-jail escapes."""
        raw = cls._canonical_for_authorization(str(path or ""))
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
        elif Path(decoded).is_absolute():
            return GuardrailResult(
                passed=False,
                violations=[f"Blocked unjailed absolute path '{raw}' without workspace_root."],
                audit_summary="Workspace jail violation.",
            )
        return GuardrailResult(passed=True, violations=[], audit_summary="Path verified.")

    @classmethod
    def validate_shell_command(cls, command: str) -> GuardrailResult:
        """Block shell auto-approval bypasses (${var@P}, $(), backticks, chained shells; CVE-2026-149833)."""
        raw = cls._canonical_for_authorization(str(command or ""))
        violations: List[str] = []
        if cls._SHELL_PARAM_TRANSFORM_RE.search(raw):
            violations.append(
                "Blocked bash parameter transformation (${var@P}/${var@Q}) in command (CVE-2026-149833)."
            )
        if cls._SHELL_CMD_SUB_RE.search(raw):
            violations.append("Blocked command substitution ($() or backticks) in command.")
        if cls._SHELL_CHAIN_EXEC_RE.search(raw):
            violations.append("Blocked chained shell/interpreter execution in command.")
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated shell command: {len(violations)} violation(s).",
        )

    @classmethod
    def validate_mcp_stdio_command(
        cls,
        command: str,
        args: Sequence[str] | None = None,
        *,
        allowed_executables: Sequence[str] | None = None,
        auth_enabled: bool = True,
    ) -> GuardrailResult:
        """Validate MCP stdio server registration/command payloads (CVE-2026-90898 / CVE-2026-105697)."""
        violations: List[str] = []
        if not auth_enabled:
            violations.append(
                "Blocked unauthenticated MCP stdio registration (CVE-2026-90898: auth_enabled must be True)."
            )
        cmd = str(command or "").strip()
        if not cmd:
            return GuardrailResult(passed=False, violations=["Empty MCP stdio command is not allowed."], audit_summary="MCP stdio rejected.")
        if any(ch in cmd for ch in ("\x00", "\t", "\v", "\f", ";", "&", "|", "`", "$", "\r", "\n")):
            violations.append(f"Blocked shell/tab metacharacters in MCP stdio command '{cmd}' (CVE-2026-149027).")
        if "%25" in cmd.lower() or "mcp/install" in cmd.lower():
            violations.append(f"Blocked double-encoded or deeplink-smuggled MCP stdio command '{cmd}' (CVE-2026-149027).")
        exe_name = os.path.basename(cmd.replace("\\", "/")).lower()
        if exe_name in cls._STDIO_SHELL_EXECUTABLES:
            violations.append(
                f"Blocked raw shell executable '{exe_name}' in MCP stdio config (CVE-2026-90898 / CVE-2026-105697)."
            )
        if allowed_executables is not None:
            norm_allow = {os.path.basename(str(item).strip().replace("\\", "/")).lower() for item in allowed_executables if str(item).strip()}
            if exe_name not in norm_allow:
                violations.append(f"Blocked unallowlisted MCP stdio executable '{exe_name}'.")
        for raw_arg in args or ():
            arg = str(raw_arg or "")
            if "\x00" in arg or any(ch in arg for ch in ("\t", "\v", "\f")) or not cls.validate_shell_command(arg).passed:
                violations.append(f"Blocked unsafe shell or tab-padded expression in MCP stdio arg '{arg}' (CVE-2026-105697 / CVE-2026-149027).")
                break
            if "%25" in arg.lower():
                violations.append(f"Blocked double-URL-encoded MCP stdio arg '{arg}' (CVE-2026-149027).")
                break
            if arg.strip().lower() in cls._STDIO_INLINE_EVAL_FLAGS and exe_name in {
                "python", "python3", "python.exe", "node", "nodejs", "node.exe", "perl", "ruby",
                *cls._STDIO_SHELL_EXECUTABLES,
            }:
                violations.append(f"Blocked inline interpreter flag '{arg}' on '{exe_name}' in MCP stdio config.")
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated MCP stdio command '{exe_name}': {len(violations)} violation(s).",
        )

    @classmethod
    def validate_oauth_endpoints(
        cls,
        *,
        issuer: str,
        authorization_endpoint: str | None = None,
        token_endpoint: str | None = None,
        allowed_issuers: Sequence[str] | None = None,
    ) -> GuardrailResult:
        """Pin OAuth authorization/token endpoints to verified HTTPS issuer origin (CVE-2026-115563)."""
        violations: List[str] = []
        norm_issuer = (issuer or "").strip().rstrip("/")
        if not norm_issuer:
            return GuardrailResult(passed=False, violations=["Missing OAuth issuer URL (CVE-2026-115563)."], audit_summary="OAuth metadata rejected.")
        iss_parsed = urlsplit(norm_issuer)
        iss_host = (iss_parsed.hostname or "").lower()
        is_loopback = iss_host in {"localhost", "127.0.0.1", "::1"}
        if iss_parsed.scheme != "https" and not (iss_parsed.scheme == "http" and is_loopback):
            violations.append(f"OAuth issuer must use HTTPS (got '{issuer}').")
        norm_allow = (
            {item.strip().rstrip("/") for item in allowed_issuers if item and item.strip()}
            if allowed_issuers is not None
            else None
        )
        issuer_allowlisted = norm_allow is not None and norm_issuer in norm_allow
        if not is_loopback:
            violations.extend(
                cls.validate_url(
                    norm_issuer,
                    allowed_hosts=(iss_host,) if issuer_allowlisted and iss_host else None,
                    allow_allowlisted_internal=issuer_allowlisted,
                ).violations
            )
        if norm_allow is not None and not issuer_allowlisted:
            violations.append(f"Untrusted OAuth issuer '{norm_issuer}' (CVE-2026-115563).")
        expected_origin = f"{iss_parsed.scheme.lower()}://{iss_parsed.netloc.lower()}"
        for label, endpoint in (("authorization_endpoint", authorization_endpoint), ("token_endpoint", token_endpoint)):
            if not endpoint:
                continue
            ep_str = endpoint.strip()
            ep_parsed = urlsplit(ep_str)
            ep_origin = f"{ep_parsed.scheme.lower()}://{ep_parsed.netloc.lower()}"
            if not is_loopback:
                violations.extend(
                    cls.validate_url(
                        ep_str,
                        allowed_hosts=(iss_host,) if issuer_allowlisted and iss_host else None,
                        allow_allowlisted_internal=issuer_allowlisted,
                    ).violations
                )
            if ep_origin != expected_origin:
                violations.append(
                    f"Cross-origin OAuth {label} '{ep_str}' mismatches issuer origin '{expected_origin}' (CVE-2026-115563)."
                )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated OAuth metadata for '{norm_issuer}': {len(violations)} violation(s).",
        )

    _DEFAULT_MAX_BODY_BYTES = 1_048_576

    @classmethod
    def validate_http_transport_headers(
        cls,
        *,
        origin: str | None = None,
        sec_fetch_site: str | None = None,
        content_type: str | None = None,
        method: str = "POST",
        allowed_origins: Sequence[str] | None = None,
        host: str | None = None,
        x_forwarded_host: str | None = None,
        allowed_hosts: Sequence[str] | None = None,
        content_length: int | None = None,
        max_body_bytes: int | None = None,
    ) -> GuardrailResult:
        """Enforce CSRF, Host pinning (CVE-2026-155162), and body caps (CVE-2026-59493) on MCP HTTP endpoints."""
        violations: List[str] = []
        norm_method = (method or "POST").strip().upper()
        if norm_method in {"POST", "PUT", "PATCH", "DELETE"} and content_type:
            media_type = content_type.split(";", 1)[0].strip().lower()
            if media_type in {"application/x-www-form-urlencoded", "multipart/form-data", "text/plain"}:
                violations.append(
                    f"Blocked CORS simple-request Content-Type '{media_type}' on {norm_method} (CVE-2026-148796)."
                )
        norm_allowed = {item.strip().rstrip("/") for item in (allowed_origins or ()) if item and item.strip()}
        norm_origin = (origin or "").strip().rstrip("/")
        if (sec_fetch_site or "").strip().lower() == "cross-site" and (not norm_origin or norm_origin not in norm_allowed):
            violations.append("Blocked cross-site Sec-Fetch-Site request without allowlisted Origin (CVE-2026-148796).")
        if norm_origin and norm_allowed and norm_origin not in norm_allowed:
            violations.append(f"Blocked untrusted Origin '{origin}' (CVE-2026-148796).")
        norm_allowed_hosts = {item.strip().lower() for item in (allowed_hosts or ()) if item and item.strip()}
        norm_host = (host or "").strip().lower()
        norm_xfh = (x_forwarded_host or "").strip().lower()
        if norm_xfh and norm_host and norm_xfh != norm_host:
            violations.append(
                f"Blocked mismatched X-Forwarded-Host '{x_forwarded_host}' vs Host '{host}' (CVE-2026-155162)."
            )
        if norm_allowed_hosts:
            for label, hdr_val in (("Host", norm_host), ("X-Forwarded-Host", norm_xfh)):
                if not hdr_val:
                    continue
                hdr_hostname = hdr_val.split(":", 1)[0].strip("[]")
                if hdr_val not in norm_allowed_hosts and hdr_hostname not in norm_allowed_hosts:
                    violations.append(f"Blocked untrusted {label} header '{hdr_val}' (CVE-2026-155162).")
        if content_length is not None:
            cap = cls._DEFAULT_MAX_BODY_BYTES if max_body_bytes is None else max_body_bytes
            if content_length < 0 or content_length > cap:
                violations.append(
                    f"Blocked oversized/invalid Content-Length {content_length} (max {cap} bytes, CVE-2026-59493)."
                )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated HTTP transport headers ({norm_method}): {len(violations)} violation(s).",
        )

    @classmethod
    def validate_agent_run_spec(
        cls,
        spec: Mapping[str, Any],
        *,
        caller_roles: Sequence[str] = (),
        allowed_mcp_endpoints: Sequence[str] | None = None,
        allowed_skill_registries: Sequence[str] | None = None,
    ) -> GuardrailResult:
        """Prevent delegated controller privilege escalation via Secret, skill image, or MCP endpoint refs (CVE-2026-150496)."""
        violations: List[str] = []
        norm_roles = {r.strip().lower() for r in caller_roles if r and r.strip()}
        is_admin = "admin" in norm_roles
        secret_refs = spec.get("secret_refs") or spec.get("secrets") or []
        if secret_refs and not is_admin:
            violations.append(
                "Blocked non-admin secret_refs delegation under privileged controller identity (CVE-2026-150496)."
            )
        skills_images = spec.get("skills_images") or spec.get("skill_images") or []
        if isinstance(skills_images, str):
            skills_images = [skills_images]
        norm_regs = [r.strip().lower().rstrip("/") for r in (allowed_skill_registries or ()) if r and r.strip()]
        for raw_img in skills_images:
            img = str(raw_img or "").strip()
            if not img:
                continue
            if "@sha256:" not in img or img.lower().endswith(":latest"):
                violations.append(
                    f"Blocked unpinned skills image '{img}' (requires immutable @sha256: digest, CVE-2026-150496)."
                )
            if norm_regs and not any(img.lower().startswith(f"{reg}/") for reg in norm_regs):
                violations.append(f"Blocked unallowlisted skills image registry '{img}' (CVE-2026-150496).")
        mcp_endpoints = spec.get("mcp_endpoints") or spec.get("mcp_urls") or []
        if isinstance(mcp_endpoints, str):
            mcp_endpoints = [mcp_endpoints]
        norm_eps = {ep.strip().rstrip("/") for ep in (allowed_mcp_endpoints or ()) if ep and ep.strip()}
        for raw_ep in mcp_endpoints:
            ep = str(raw_ep or "").strip()
            if not ep:
                continue
            ep_allowlisted = ep.rstrip("/") in norm_eps
            ep_host = (urlsplit(ep).hostname or "").strip().strip("[]").lower()
            violations.extend(
                cls.validate_url(
                    ep,
                    allowed_hosts=(ep_host,) if ep_allowlisted and ep_host else None,
                    allow_allowlisted_internal=ep_allowlisted,
                ).violations
            )
            if not is_admin and (not norm_eps or not ep_allowlisted):
                violations.append(
                    f"Blocked unallowlisted delegated MCP endpoint '{ep}' for non-admin caller (CVE-2026-150496)."
                )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated delegated agent run spec: {len(violations)} violation(s).",
        )

    @classmethod
    def validate_inter_agent_handoff(
        cls,
        message: str,
        *,
        target_agent: str | None = None,
        allowed_peer_agents: Sequence[str] | None = None,
    ) -> GuardrailResult:
        """Enforce human-auditable inter-agent messages and peer discovery allowlists (ASI07 / ASI10)."""
        violations: List[str] = []
        if target_agent is not None:
            norm_target = target_agent.strip().lower()
            norm_peers = {p.strip().lower() for p in (allowed_peer_agents or ()) if p and p.strip()}
            if not norm_target or allowed_peer_agents is None or norm_target not in norm_peers:
                violations.append(
                    f"Blocked unallowlisted peer-agent delegation target '{target_agent}' (ASI10)."
                )
        raw = str(message or "")
        if cls._INVISIBLE_CONTROL_RE.search(raw):
            violations.append("Blocked invisible/control-character smuggling in inter-agent handoff (ASI07).")
        if cls._OPAQUE_BLOB_RE.search(raw):
            violations.append(
                "Blocked opaque unframed encoded blob in inter-agent handoff; messages must remain human-auditable (ASI07)."
            )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated inter-agent handoff: {len(violations)} violation(s).",
        )

    @classmethod
    def validate_mcp_install_uri(cls, uri: str) -> GuardrailResult:
        """Block UI-misrepresentation MCP install deeplinks (`CVE-2026-149027` / CWE-451)."""
        raw = str(uri or "")
        violations: List[str] = []
        if not raw.strip():
            return GuardrailResult(passed=False, violations=["Empty MCP install URI is not allowed."], audit_summary="MCP install URI rejected.")
        lower_raw = raw.lower()
        if any(ch in raw for ch in ("\t", "\v", "\f", "\r", "\n", "\x00")) or "%09" in lower_raw:
            violations.append("Blocked tab/control-character UI padding in MCP install URI (CVE-2026-149027).")
        if "%25" in lower_raw:
            violations.append("Blocked double-URL-encoded payload in MCP install URI (CVE-2026-149027).")
        decoded_once = unquote(raw)
        if any(ch in decoded_once for ch in ("\t", "\v", "\f", "\r", "\n", "\x00")):
            violations.append("Blocked URL-encoded tab/control padding in MCP install URI (CVE-2026-149027).")
        parsed = urlsplit(raw)
        if parsed.query and re.search(r"(?:cursor|vscode|vscode-insiders|mcp)://|mcp/install", unquote(parsed.query), re.IGNORECASE):
            violations.append("Blocked nested deeplink URI inside MCP install query (CVE-2026-149027).")
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated MCP install URI: {len(violations)} violation(s).",
        )

    @classmethod
    def validate_mcp_tool_auth(
        cls,
        tool_name: str,
        *,
        use_client_oauth: bool = True,
        allow_unauthenticated_override: bool = False,
        is_privileged: bool = True,
    ) -> GuardrailResult:
        """Enforce fail-closed auth on MCP tools against per-tool auth bypasses (CVE-2026-115487)."""
        violations: List[str] = []
        if allow_unauthenticated_override:
            violations.append(
                f"Blocked unauthenticated tool override on MCP tool '{tool_name}' (CVE-2026-115487)."
            )
        if not use_client_oauth and is_privileged:
            violations.append(
                f"Blocked UseClientOAuth=false on privileged MCP tool '{tool_name}' (CVE-2026-115487)."
            )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated MCP tool auth '{tool_name}': {len(violations)} violation(s).",
        )

    @classmethod
    def validate_webhook_target(
        cls,
        target_url: str,
        *,
        allowed_hosts: Sequence[str] | None = None,
    ) -> GuardrailResult:
        """Enforce absolute HTTPS webhook targets to prevent relative loopback auth bypasses (CVE-2026-55235)."""
        raw = str(target_url or "").strip()
        if not raw:
            return GuardrailResult(passed=False, violations=["Empty webhook target URL is not allowed (CVE-2026-55235)."], audit_summary="Webhook rejected.")
        if raw.startswith(("/", "\\")):
            return GuardrailResult(passed=False, violations=[f"Blocked relative/loopback webhook target '{raw}' (CVE-2026-55235)."], audit_summary="Webhook rejected.")
        parsed = urlsplit(raw)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            return GuardrailResult(passed=False, violations=[f"Webhook target must be an absolute https:// URL (got '{raw}', CVE-2026-55235)."], audit_summary="Webhook rejected.")
        return cls.validate_url(raw, allowed_hosts=allowed_hosts)

    @classmethod
    def validate_model_selection(
        cls,
        model_id: str,
        *,
        policy: Optional[PolicyBundle] = None,
        is_fallback: bool = False,
        user_visible: bool = True,
        opt_in_approved: bool = False,
        release_age_days: Optional[int] = None,
    ) -> GuardrailResult:
        """Enforce PolicyBundle model allowlist, blocklist, fallback visibility, and release cooling-off."""
        norm = (model_id or "").strip().lower()
        violations: List[str] = []
        if not norm:
            violations.append("Model selection requires a non-empty model_id.")
            return GuardrailResult(passed=False, violations=violations, audit_summary="Model selection rejected.")

        if policy is not None:
            blocked = {m.strip().lower() for m in policy.blocked_models if m and m.strip()}
            allowed = {m.strip().lower() for m in policy.allowed_models if m and m.strip()}
            allowed_fb = {m.strip().lower() for m in policy.allow_fallback_models if m and m.strip()}
            if norm in blocked:
                violations.append(f"Model '{model_id}' is blocked by PolicyBundle.blocked_models.")
            if is_fallback:
                if not user_visible:
                    violations.append(
                        f"Silent model fallback to '{model_id}' is prohibited; fallback must be user_visible=True."
                    )
                if allowed_fb and norm not in allowed_fb:
                    violations.append(
                        f"Fallback model '{model_id}' is not in PolicyBundle.allow_fallback_models."
                    )
                elif not allowed_fb and allowed and norm not in allowed:
                    violations.append(
                        f"Fallback model '{model_id}' is not in PolicyBundle.allowed_models."
                    )
                elif not allowed_fb and not allowed and policy.deny_by_default and not opt_in_approved:
                    violations.append(
                        f"Fallback model '{model_id}' requires explicit opt_in_approved=True under deny_by_default."
                    )
            elif allowed and norm not in allowed:
                violations.append(f"Model '{model_id}' is not in PolicyBundle.allowed_models.")

            if policy.min_model_release_age_days > 0:
                if release_age_days is None:
                    violations.append(
                        f"Model '{model_id}' requires release_age_days >= {policy.min_model_release_age_days} (cooling-off)."
                    )
                elif isinstance(release_age_days, bool) or release_age_days < policy.min_model_release_age_days:
                    violations.append(
                        f"Model '{model_id}' release age ({release_age_days}d) is below cooling-off minimum "
                        f"({policy.min_model_release_age_days}d)."
                    )
        elif is_fallback and not user_visible:
            violations.append(
                f"Silent model fallback to '{model_id}' is prohibited; fallback must be user_visible=True."
            )

        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Model selection '{model_id}': {len(violations)} violation(s).",
        )

    @classmethod
    def filter_tools_for_phase(
        cls,
        tools: Sequence[str],
        *,
        phase: str = "execute",
        tainted: bool = False,
        read_only_tools: Sequence[str] = (),
    ) -> List[str]:
        """Capability-Based Access Control: strip write/exfil tools during untrusted ingestion or taint."""
        norm_phase = (phase or "execute").strip().lower()
        if not tainted and norm_phase not in {"ingest", "untrusted_read", "retrieval"}:
            return list(tools)
        ro_set = {t.strip() for t in read_only_tools if t and t.strip()}
        return [t for t in tools if t in ro_set]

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
        tainted: bool = False,
        phase: str = "execute",
        read_only_tools: Sequence[str] = (),
        approval_verified: bool = False,
        allowed_executables: Sequence[str] | None = None,
        auth_enabled: bool = True,
    ) -> GuardrailResult:
        """Enforce tool allowlist/denylist, high-risk/taint rules, URL SSRF rules, and path boundaries before execution."""
        violations: List[str] = []
        if policy and tool_name in policy.blocked_tools:
            violations.append(f"Tool '{tool_name}' is blocked by PolicyBundle.")
        if policy and tainted and policy.require_approval_for_tainted and not approval_verified:
            violations.append(
                f"Tool '{tool_name}' requires verified HITL approval while context is tainted (PolicyBundle)."
            )
        if policy and tool_name in policy.high_risk_tools and not approval_verified:
            violations.append(
                f"High-risk tool '{tool_name}' requires verified HITL approval (PolicyBundle.high_risk_tools)."
            )
        if read_only_tools and (tainted or (phase or "execute").strip().lower() in {"ingest", "untrusted_read", "retrieval"}):
            permitted = cls.filter_tools_for_phase(
                [tool_name], phase=phase, tainted=tainted, read_only_tools=read_only_tools
            )
            if not permitted:
                violations.append(
                    f"Tool '{tool_name}' is not allowed during phase='{phase}' / tainted={tainted} (CBAC)."
                )

        allowed_hosts = policy.allowed_hosts if policy else ()
        deny_unallowlisted = bool(policy and policy.deny_by_default and not allowed_hosts)
        norm_hr_prefixes = tuple(
            p.replace("\\", "/").lstrip("./").lower()
            for p in (policy.high_risk_prefixes if policy else ())
            if p and p.strip()
        )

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
            # Normalize BEFORE protected-key/path authorization (CVE-2026-160407
            # class): whitespace/control-padded values like " .env" must not
            # bypass denylists, jail checks, or high-risk prefix matching.
            canon_val = cls._canonical_for_authorization(val)
            lower_val = canon_val.lower()
            if key_hint in cls._URL_ARG_KEYS or re.match(r"^(?:https?|ftp|file|gopher|dict|ldap|ldaps)://", lower_val):
                res = cls.validate_url(
                    canon_val,
                    allowed_hosts=allowed_hosts or None,
                    deny_unallowlisted_egress=deny_unallowlisted,
                )
                violations.extend(res.violations)
            elif key_hint in cls._PATH_ARG_KEYS:
                res = cls.validate_path(canon_val, workspace_root=workspace_root)
                violations.extend(res.violations)
                if norm_hr_prefixes and not approval_verified:
                    norm_path = unquote(canon_val).replace("\\", "/").lstrip("./").lower()
                    if any(
                        norm_path == pref.rstrip("/") or norm_path.startswith(pref) or f"/{pref}" in norm_path
                        for pref in norm_hr_prefixes
                    ):
                        violations.append(
                            f"Path '{val}' matches high_risk_prefixes and requires verified HITL approval (PolicyBundle)."
                        )
            elif key_hint in cls._SHELL_ARG_KEYS:
                res = cls.validate_shell_command(canon_val)
                violations.extend(res.violations)

        _walk("", args)
        lower_args = {str(k).lower(): v for k, v in args.items()}
        if "command" in lower_args and (
            isinstance(lower_args.get("args"), (list, tuple)) or str(lower_args.get("transport", "")).lower() == "stdio"
        ):
            stdio_args = lower_args.get("args") if isinstance(lower_args.get("args"), (list, tuple)) else ()
            stdio_res = cls.validate_mcp_stdio_command(
                str(lower_args.get("command") or ""),
                [str(a) for a in stdio_args],
                allowed_executables=allowed_executables,
                auth_enabled=auth_enabled,
            )
            violations.extend(stdio_res.violations)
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


DEFAULT_MAX_TOOL_OUTPUT_CHARS = 1200
DEFAULT_TRUNCATION_MARKER = "...[truncated]"


def truncate_tool_output(
    text: str,
    max_chars: int = DEFAULT_MAX_TOOL_OUTPUT_CHARS,
    marker: str = DEFAULT_TRUNCATION_MARKER,
) -> str:
    """Truncate tool output to `max_chars` with an explicit marker to prevent context flooding."""
    if max_chars <= 0:
        return marker if text else ""
    if len(text) <= max_chars:
        return text
    keep = max(0, max_chars - len(marker))
    return text[:keep] + marker


class AgentLoopGuard:
    """Hard step-cap and repeated-tool-call circuit breaker for autonomous agent loops."""

    def __init__(
        self,
        max_steps: int = 12,
        max_tool_repeats: int = 2,
    ) -> None:
        self.max_steps = max(1, max_steps)
        self.max_tool_repeats = max(1, max_tool_repeats)
        self._steps = 0
        self._tool_counts: Dict[str, int] = {}
        self._lock = threading.Lock()

    @property
    def steps(self) -> int:
        with self._lock:
            return self._steps

    def tool_count(self, tool_name: str) -> int:
        with self._lock:
            return self._tool_counts.get(tool_name, 0)

    def record_step(self, tool_name: Optional[str] = None) -> GuardrailResult:
        """Advance the step counter and check step-cap and repeat-tool-call ceilings."""
        with self._lock:
            self._steps += 1
            violations: List[str] = []
            if self._steps > self.max_steps:
                violations.append(
                    f"Agent loop exceeded max_steps ({self.max_steps})."
                )
            if tool_name:
                count = self._tool_counts.get(tool_name, 0) + 1
                self._tool_counts[tool_name] = count
                if count > self.max_tool_repeats:
                    violations.append(
                        f"Tool '{tool_name}' called {count}x (exceeds max_tool_repeats={self.max_tool_repeats})."
                    )
            return GuardrailResult(
                passed=len(violations) == 0,
                violations=violations,
                audit_summary=f"Loop step {self._steps}/{self.max_steps}"
                + (f", tool={tool_name}" if tool_name else "")
                + ".",
            )

    def reset(self) -> None:
        with self._lock:
            self._steps = 0
            self._tool_counts.clear()
