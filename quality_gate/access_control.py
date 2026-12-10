"""Reusable zero-trust RBAC access-control enforcement."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable, Optional, Sequence


@dataclass(frozen=True)
class AccessDecision:
    """Result of evaluating an access-control policy."""

    allowed: bool
    granted_roles: tuple[str, ...]
    missing_roles: tuple[str, ...]
    reason: str
    require_approval: bool = False
    args_sha256: str = ""
    required_approvers: int = 1


class RolePolicy:
    """Configurable role-based access control (RBAC) policy."""

    def __init__(
        self,
        known_roles: Optional[Iterable[str]] = None,
        deny_by_default: bool = True,
    ) -> None:
        self.known_roles: frozenset[str] = (
            frozenset(r.strip().lower() for r in known_roles if r and r.strip())
            if known_roles is not None
            else frozenset()
        )
        self.deny_by_default = deny_by_default

    def sanitize_roles(self, roles: Optional[Iterable[str]]) -> tuple[str, ...]:
        """Normalize and filter roles against `known_roles` when configured."""
        if not roles:
            return ()
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in roles:
            role = (raw or "").strip().lower()
            if not role or role in seen:
                continue
            if self.known_roles and role not in self.known_roles:
                continue
            seen.add(role)
            cleaned.append(role)
        return tuple(cleaned)

    @staticmethod
    def hash_args(args_payload: str) -> str:
        """Compute deterministic SHA-256 digest for argument-bound HITL approval."""
        return hashlib.sha256(args_payload.encode("utf-8")).hexdigest()

    def evaluate(
        self,
        user_roles: Optional[Iterable[str]],
        required_roles: Sequence[str],
        require_all: bool = False,
        *,
        require_approval: bool = False,
        args_payload: Optional[str] = None,
        required_approvers: int = 1,
    ) -> AccessDecision:
        """Evaluate whether `user_roles` satisfies `required_roles`."""
        granted = self.sanitize_roles(user_roles)
        required = tuple(
            r.strip().lower() for r in required_roles if r and r.strip()
        )

        if not required:
            if self.deny_by_default and not granted:
                return AccessDecision(
                    allowed=False,
                    granted_roles=granted,
                    missing_roles=(),
                    reason="Denied by default: no valid roles presented.",
                )
            return AccessDecision(
                allowed=True,
                granted_roles=granted,
                missing_roles=(),
                reason="Allowed: no specific roles required.",
            )

        granted_set = set(granted)
        missing = tuple(r for r in required if r not in granted_set)

        if require_all:
            allowed = len(missing) == 0
        else:
            allowed = any(r in granted_set for r in required)

        if allowed:
            args_digest = (
                self.hash_args(args_payload) if args_payload is not None else ""
            )
            if require_approval:
                return AccessDecision(
                    allowed=False,
                    granted_roles=granted,
                    missing_roles=missing if not require_all else (),
                    reason="Approval required before execution.",
                    require_approval=True,
                    args_sha256=args_digest,
                    required_approvers=max(1, required_approvers),
                )
            return AccessDecision(
                allowed=True,
                granted_roles=granted,
                missing_roles=missing if not require_all else (),
                reason="Access granted.",
                args_sha256=args_digest,
            )

        return AccessDecision(
            allowed=False,
            granted_roles=granted,
            missing_roles=missing,
            reason=f"Access denied: missing required role(s) {missing}.",
        )
