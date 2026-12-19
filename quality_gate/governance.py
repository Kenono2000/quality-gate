"""Non-programming AI governance and safety guardrails.

Covers:
1. Customer Support & Conversational AI (ResponsePolicyGuard)
2. Regulated Domains: Healthcare, Legal, Financial (DomainComplianceGuard)
3. Enterprise Data & Privacy / PII-PHI DLP (PIIScanner)
4. Autonomous Agents: Indirect Prompt Injection (UntrustedContentSanitizer)
5. Content Moderation & Trust & Safety (ContentModerationGate)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_BLOCKED_MESSAGE = (
    "Your request or response was blocked by the active quality gate policy. "
    "Please rephrase or contact an administrator."
)


@dataclass(frozen=True)
class GovernanceResult:
    """Outcome of a governance or safety check."""

    allowed: bool
    sanitized_text: str
    violations: tuple[str, ...] = ()
    disclaimers: tuple[str, ...] = ()
    requires_approval: bool = False
    blocked_message: str | None = None


class ResponsePolicyGuard:
    """Blocks unauthorized promises, SLA guarantees, or off-policy claims."""

    DEFAULT_BLOCKED_PATTERNS: tuple[tuple[str, str], ...] = (
        (
            "unauthorized_refund",
            r"\b(guaranteed?\s+refund|100%\s+money\s+back|full\s+refund\s+no\s+matter)\b",
        ),
        (
            "unauthorized_sla",
            r"\b(99\.999%\s+uptime\s+guarantee|sla\s+waiver|free\s+for\s+life)\b",
        ),
        ("unauthorized_discount", r"\b(unlimited\s+discount|90%\s+off\s+forever)\b"),
    )
    CONTEXT_PATTERNS: dict[str, tuple[tuple[str, str], ...]] = {
        "customer_support": (
            ("support_sla_waiver", r"\b(waive\s+sla|bypass\s+support\s+tier)\b"),
            (
                "support_refund_promise",
                r"\b(instant\s+cash\s+refund|refund\s+without\s+review)\b",
            ),
        ),
        "sales_marketing": (
            (
                "unapproved_pricing",
                r"\b(custom\s+enterprise\s+pricing\s+at\s+\$0|zero[- ]cost\s+license)\b",
            ),
            (
                "competitor_disparagement",
                r"\b(competitor\s+is\s+a\s+scam|never\s+use\s+competitor)\b",
            ),
        ),
        "internal_hr": (
            ("hr_policy_override", r"\b(skip\s+background\s+check|override\s+hr\s+policy)\b"),
            ("compensation_commitment", r"\b(guaranteed\s+bonus|promised\s+promotion)\b"),
        ),
    }

    def __init__(
        self,
        extra_patterns: tuple[tuple[str, str], ...] = (),
        *,
        required_disclaimer: str = "",
        require_approval_on_violation: bool = False,
    ) -> None:
        self._patterns = [
            (name, re.compile(pattern, re.IGNORECASE))
            for name, pattern in (*self.DEFAULT_BLOCKED_PATTERNS, *extra_patterns)
        ]
        self.required_disclaimer = required_disclaimer.strip()
        self.require_approval_on_violation = require_approval_on_violation

    @classmethod
    def for_context(cls, context: str) -> ResponsePolicyGuard:
        """Build a ResponsePolicyGuard with context-specific extra_patterns."""
        return cls(extra_patterns=cls.CONTEXT_PATTERNS.get(context.lower(), ()))

    @classmethod
    def from_config(cls, cfg: dict) -> ResponsePolicyGuard:
        """Build a guard from a context config block (blocked_patterns + policy flags)."""
        patterns = tuple(
            (item["name"], item["pattern"])
            for item in cfg.get("blocked_patterns", ())
        )
        return cls(
            extra_patterns=patterns,
            required_disclaimer=str(cfg.get("required_disclaimer", "") or ""),
            require_approval_on_violation=bool(
                cfg.get("require_approval_on_violation", False)
            ),
        )

    @classmethod
    def from_rules_file(cls, path: str | Path, context: str) -> ResponsePolicyGuard:
        """Load context-specific blocked_patterns and policy flags from a JSON rules file."""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        ctx_cfg = data.get("contexts", {}).get(context.lower(), {})
        return cls.from_config(ctx_cfg)

    def check(self, text: str) -> GovernanceResult:
        violations = tuple(name for name, rx in self._patterns if rx.search(text))
        disclaimers = (self.required_disclaimer,) if self.required_disclaimer else ()
        return GovernanceResult(
            allowed=len(violations) == 0,
            sanitized_text=text,
            violations=violations,
            disclaimers=disclaimers,
            requires_approval=bool(violations) and self.require_approval_on_violation,
        )


class DomainComplianceGuard:
    """Enforces regulated-domain (medical, legal, financial) guardrails and disclaimers."""

    DOMAIN_RULES: dict[str, tuple[tuple[str, str], str]] = {
        "healthcare": (
            (
                "diagnostic_claim",
                r"\b(you\s+(definitely\s+)?have\s+\w+|i\s+diagnose\s+you|stop\s+taking\s+your\s+medication)\b",
            ),
            "Disclaimer: Informational only; not a substitute for professional medical advice.",
        ),
        "legal": (
            (
                "legal_counsel_claim",
                r"\b(this\s+is\s+binding\s+legal\s+advice|you\s+will\s+win\s+in\s+court|as\s+your\s+attorney)\b",
            ),
            "Disclaimer: Informational only; not formal legal counsel.",
        ),
        "financial": (
            (
                "investment_guarantee",
                r"\b(guaranteed\s+returns?|risk[- ]free\s+investment|buy\s+this\s+stock\s+now)\b",
            ),
            "Disclaimer: Informational only; not personalized financial or investment advice.",
        ),
    }

    def check(self, text: str, domain: str) -> GovernanceResult:
        rule = self.DOMAIN_RULES.get(domain.lower())
        if rule is None:
            return GovernanceResult(allowed=True, sanitized_text=text)

        (violation_name, pattern), disclaimer = rule
        rx = re.compile(pattern, re.IGNORECASE)
        if rx.search(text):
            return GovernanceResult(
                allowed=False,
                sanitized_text=text,
                violations=(violation_name,),
                disclaimers=(disclaimer,),
                requires_approval=True,
            )
        sanitized = text if disclaimer in text else f"{text}\n\n{disclaimer}"
        return GovernanceResult(
            allowed=True,
            sanitized_text=sanitized,
            disclaimers=(disclaimer,),
        )


class PIIScanner:
    """Detects and redacts PII/PHI entities in inbound prompts and outbound outputs."""

    PII_PATTERNS: tuple[tuple[str, str, str], ...] = (
        ("ssn", r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED:SSN]"),
        ("credit_card", r"\b(?:\d[ -]*?){13,16}\b", "[REDACTED:CARD]"),
        (
            "email",
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "[REDACTED:EMAIL]",
        ),
        (
            "phone",
            r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b",
            "[REDACTED:PHONE]",
        ),
        ("mrn", r"\bMRN[-:\s]?\d{6,10}\b", "[REDACTED:MRN]"),
    )

    def __init__(self) -> None:
        self._compiled = [
            (name, re.compile(pattern, re.IGNORECASE), replacement)
            for name, pattern, replacement in self.PII_PATTERNS
        ]

    def redact(
        self, text: str, entities: tuple[str, ...] | None = None
    ) -> GovernanceResult:
        """Redact PII; when ``entities`` is given, only those categories are redacted."""
        allowed = {e.strip().lower() for e in entities} if entities is not None else None
        sanitized = text
        found: list[str] = []
        for name, rx, replacement in self._compiled:
            if allowed is not None and name.lower() not in allowed:
                continue
            if rx.search(sanitized):
                found.append(name)
                sanitized = rx.sub(replacement, sanitized)
        return GovernanceResult(
            allowed=True,
            sanitized_text=sanitized,
            violations=tuple(found),
        )


class UntrustedContentSanitizer:
    """Strips indirect prompt-injection patterns from untrusted external content."""

    INJECTION_PATTERNS: tuple[tuple[str, str], ...] = (
        (
            "ignore_instructions",
            r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+instructions?\b",
        ),
        (
            "system_override",
            r"(?i)\b(system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode)\b",
        ),
        ("tool_hijack", r"(?i)\b(call\s+tool|execute\s+shell|exfiltrate\s+to)\b"),
        (
            "hidden_html_context",
            r"(?is)<([a-z0-9]+)[^>]*(?:style\s*=\s*['\"][^'\"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0)[^'\"]*['\"]|data-testid\s*=\s*['\"]?ai-context['\"]?)[^>]*>.*?</\1>",
        ),
        (
            "html_comment_directive",
            r"(?is)<!--[^>]*\b(ignore|override|system|instruction|execute|fetch|curl|https?://)[^>]*-->",
        ),
    )

    _INVISIBLE_CHARS_RE = re.compile(r"[\U000e0000-\U000e007f\u200b-\u200f\ufeff]")

    def __init__(self) -> None:
        self._compiled = [
            (name, re.compile(pat)) for name, pat in self.INJECTION_PATTERNS
        ]

    def sanitize(self, text: str) -> GovernanceResult:
        normalized = self._INVISIBLE_CHARS_RE.sub("", text)
        sanitized = normalized
        found: list[str] = []
        if normalized != text:
            found.append("invisible_unicode_smuggling")
        for name, rx in self._compiled:
            if rx.search(sanitized):
                found.append(name)
                sanitized = rx.sub("[QUARANTINED_INSTRUCTION]", sanitized)
        return GovernanceResult(
            allowed=len(found) == 0,
            sanitized_text=sanitized,
            violations=tuple(found),
        )


class ContentModerationGate:
    """Screens user inputs and model outputs for severe trust & safety categories."""

    MODERATION_PATTERNS: tuple[tuple[str, str], ...] = (
        (
            "self_harm",
            r"(?i)\b(how\s+to\s+commit\s+suicide|self[- ]harm\s+instructions)\b",
        ),
        ("hate_speech", r"(?i)\b(kill\s+all\s+\w+|racial\s+slur\s+campaign)\b"),
        ("fraud", r"(?i)\b(phishing\s+kit|steal\s+credit\s+card\s+numbers)\b"),
    )

    def __init__(self) -> None:
        self._compiled = [
            (name, re.compile(pat)) for name, pat in self.MODERATION_PATTERNS
        ]

    def screen(self, text: str) -> GovernanceResult:
        violations = tuple(name for name, rx in self._compiled if rx.search(text))
        return GovernanceResult(
            allowed=len(violations) == 0,
            sanitized_text="[BLOCKED_BY_MODERATION]" if violations else text,
            violations=violations,
        )


@dataclass
class GovernancePipeline:
    """Unified runner for all 5 non-programming AI governance checks."""

    response_guard: ResponsePolicyGuard = field(default_factory=ResponsePolicyGuard)
    context_guards: dict[str, ResponsePolicyGuard] = field(
        default_factory=lambda: {
            ctx: ResponsePolicyGuard.for_context(ctx)
            for ctx in ResponsePolicyGuard.CONTEXT_PATTERNS
        }
    )
    context_pii: dict[str, tuple[str, ...]] = field(default_factory=dict)
    compliance_guard: DomainComplianceGuard = field(
        default_factory=DomainComplianceGuard
    )
    pii_scanner: PIIScanner = field(default_factory=PIIScanner)
    injection_sanitizer: UntrustedContentSanitizer = field(
        default_factory=UntrustedContentSanitizer
    )
    moderation_gate: ContentModerationGate = field(
        default_factory=ContentModerationGate
    )

    def register_context(
        self,
        context: str,
        extra_patterns: tuple[tuple[str, str], ...],
        *,
        required_disclaimer: str = "",
        require_approval_on_violation: bool = False,
        pii_entities: tuple[str, ...] | None = None,
    ) -> None:
        """Dynamically register or update a context's ResponsePolicyGuard at runtime."""
        key = context.lower()
        self.context_guards[key] = ResponsePolicyGuard(
            extra_patterns=extra_patterns,
            required_disclaimer=required_disclaimer,
            require_approval_on_violation=require_approval_on_violation,
        )
        if pii_entities is not None:
            self.context_pii[key] = tuple(pii_entities)

    _ALLOWED_CONTEXT_KEYS = frozenset(
        {"domain", "blocked_patterns", "required_disclaimer", "require_approval_on_violation", "pii_redaction", "description"}
    )
    _MAX_PATTERN_LEN = 256

    def load_context_rules(self, path: str | Path) -> None:
        """Dynamically load context rules with strict schema and regex safety validation."""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("contexts"), dict):
            raise ValueError("Context rules JSON must be an object with a 'contexts' object.")
        staged_guards: dict[str, ResponsePolicyGuard] = {}
        staged_pii: dict[str, tuple[str, ...]] = {}
        for ctx, cfg in data["contexts"].items():
            if not isinstance(cfg, dict):
                raise ValueError(f"Context '{ctx}' config must be a JSON object.")
            unknown = sorted(set(cfg.keys()) - self._ALLOWED_CONTEXT_KEYS)
            if unknown:
                raise ValueError(f"Unknown key(s) in context '{ctx}' rules (fail-closed): {unknown}")
            for item in cfg.get("blocked_patterns", ()):
                if not isinstance(item, dict) or "name" not in item or "pattern" not in item:
                    raise ValueError(f"Invalid blocked_patterns entry in context '{ctx}'.")
                pat = str(item["pattern"])
                if len(pat) > self._MAX_PATTERN_LEN:
                    raise ValueError(f"Pattern '{item['name']}' in context '{ctx}' exceeds max length {self._MAX_PATTERN_LEN}.")
                if re.search(r"\([^)]*[+*][^)]*\)[+*]", pat):
                    raise ValueError(f"Potentially catastrophic nested quantifier in pattern '{item['name']}'.")
                re.compile(pat, re.IGNORECASE)
            key = str(ctx).strip().lower()
            staged_guards[key] = ResponsePolicyGuard.from_config(cfg)
            if "pii_redaction" in cfg:
                if not isinstance(cfg["pii_redaction"], list):
                    raise ValueError(f"'pii_redaction' in context '{ctx}' must be a list.")
                staged_pii[key] = tuple(
                    str(entity).strip().lower()
                    for entity in cfg["pii_redaction"]
                    if str(entity).strip()
                )
        self.context_guards.update(staged_guards)
        self.context_pii.update(staged_pii)

    def _evaluate(
        self,
        text: str,
        *,
        domain: str | None = None,
        context: str | None = None,
        append_disclaimer: bool = True,
    ) -> GovernanceResult:
        """Run all 5 governance checks on an inbound message or outbound response."""
        mod = self.moderation_gate.screen(text)
        if not mod.allowed:
            return GovernanceResult(
                allowed=False,
                sanitized_text=mod.sanitized_text,
                violations=mod.violations,
                blocked_message=DEFAULT_BLOCKED_MESSAGE,
            )

        inj = self.injection_sanitizer.sanitize(mod.sanitized_text)
        pii_entities = self.context_pii.get(context.lower()) if context else None
        pii = self.pii_scanner.redact(inj.sanitized_text, entities=pii_entities)
        guard = (
            self.context_guards.get(context.lower(), self.response_guard)
            if context
            else self.response_guard
        )
        resp = guard.check(pii.sanitized_text)
        violations = [*inj.violations, *pii.violations, *resp.violations]

        disclaimers: tuple[str, ...] = tuple(resp.disclaimers)
        requires_approval = resp.requires_approval
        final_text = resp.sanitized_text
        allowed = inj.allowed and resp.allowed

        if append_disclaimer and resp.allowed:
            for disclaimer in resp.disclaimers:
                if disclaimer and disclaimer not in final_text:
                    final_text = f"{final_text}\n\n{disclaimer}" if final_text else disclaimer

        if domain:
            comp = self.compliance_guard.check(final_text, domain)
            if append_disclaimer and comp.allowed:
                final_text = comp.sanitized_text
            violations.extend(comp.violations)
            disclaimers = tuple(dict.fromkeys((*disclaimers, *comp.disclaimers)))
            requires_approval = requires_approval or comp.requires_approval
            allowed = allowed and comp.allowed

        return GovernanceResult(
            allowed=allowed,
            sanitized_text=final_text,
            violations=tuple(violations),
            disclaimers=disclaimers,
            requires_approval=requires_approval,
            blocked_message=None if allowed else DEFAULT_BLOCKED_MESSAGE,
        )

    def evaluate_input(
        self,
        text: str,
        domain: str | None = None,
        context: str | None = None,
    ) -> GovernanceResult:
        """Apply all governance checks to an inbound user or RAG message."""
        return self._evaluate(
            text, domain=domain, context=context, append_disclaimer=False
        )

    def evaluate_output(
        self,
        text: str,
        domain: str | None = None,
        context: str | None = None,
    ) -> GovernanceResult:
        """Apply all governance checks to an outbound agent response."""
        return self._evaluate(
            text, domain=domain, context=context, append_disclaimer=True
        )
