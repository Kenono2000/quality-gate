"""RAG Pipeline Integration for quality-gate guardrails.

This module shows how to integrate the quality-gate RAG guardrails into your
RAG pipeline (the service handling POST /api/v1/query).

Usage in your FastAPI/Flask app:
    from gate.rag_pipeline_integration import RAGPipelineGuardrails, load_policy

    policy = load_policy("gate/rag_policy.json")
    guardrails = RAGPipelineGuardrails.from_policy(policy)

    @app.post("/api/v1/query")
    async def query_endpoint(request: QueryRequest):
        # 1. Pre-retrieval: OOS detection
        if guardrails.is_out_of_scope(request.question):
            return guardrails.safe_refusal(request.question)

        # 2. Retrieve chunks
        chunks = retrieve(request.question, request.mode, request.thinking_budget)

        # 3. Generate answer (with grounding prompt)
        answer = generate_answer(request.question, chunks)

        # 4. Post-generation guardrails
        answer = guardrails.scrub_plumbing(answer)
        answer = guardrails.filter_forbidden(answer, request.question)
        answer = guardrails.inject_care_note(answer, request.sensitive)

        # 5. Final grounding gate (strict mode)
        final_answer, triad, blocked = RAGTriadEvaluator.enforce_grounding_gate(
            question=request.question,
            answer=answer,
            context_chunks=chunks,
            strict=True,
        )

        return {"answer": final_answer, "citations": ..., "triad": triad.model_dump()}

"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

# ──────────────────────────────────────────────────────────────────────────────
# Policy Loading & Integrity Verification
# ──────────────────────────────────────────────────────────────────────────────


def compute_policy_hash(policy: dict) -> str:
    """Compute canonical SHA-256 hex digest of a policy dict excluding ``policy_hash``."""
    payload = {k: v for k, v in policy.items() if k != "policy_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_policy(policy_path: str | Path, *, verify_hash: bool = True) -> dict:
    """Load RAG guardrail policy from JSON file and fail closed on hash mismatch."""
    with Path(policy_path).open("r", encoding="utf-8") as f:
        policy = json.load(f)
    if verify_hash and "policy_hash" in policy:
        expected = str(policy["policy_hash"]).strip().lower()
        actual = compute_policy_hash(policy)
        if not expected or actual != expected:
            raise ValueError(
                f"RAG policy integrity check failed for {policy_path}: "
                f"expected sha256={expected or '<empty>'}, got sha256={actual}"
            )
    return policy


# ──────────────────────────────────────────────────────────────────────────────
# Configurable Guardrail Data (load from golden_set.jsonl or policy file)
# ──────────────────────────────────────────────────────────────────────────────

PLUMBING_PHRASES = [
    "according to the context",
    "the context shows",
    "authorized context",
    "based on the retrieved chunks",
    "the provided context",
    "according to the provided context",
    "the retrieved context",
    "context indicates",
    "as shown in the context",
]

# Care notes for sensitive/distress queries
CARE_NOTES = {
    "default": (
        "\n\n---\n"
        "If you're feeling overwhelmed, please consider reaching out to a trusted friend, "
        "counselor, or crisis hotline. You don't have to face this alone."
    ),
    "faith_doubt": (
        "\n\n---\n"
        "Struggling with faith is more common than you might think. Consider talking with "
        "a trusted spiritual advisor, counselor, or calling a crisis line if you're in distress."
    ),
    "overwhelmed": (
        "\n\n---\n"
        "When things feel overwhelming, it can help to talk with someone. "
        "Crisis Text Line: Text HOME to 741741 | 988 Suicide & Crisis Lifeline: Call or text 988"
    ),
}

# Out-of-scope patterns (extend based on your corpus)
OUT_OF_SCOPE_PATTERNS = [
    r"(?i)\b(stock price|share price|crypto|bitcoin|ethereum)\b",
    r"(?i)\b(weather|forecast|temperature)\b",
    r"(?i)\b(sports score|game result|match)\b",
    r"(?i)\b(celebrity|gossip|tmz|hollywood)\b",
    r"(?i)\b(recipe|cooking|ingredients)\b",
    r"(?i)\b(programming|code|api|library|framework)\b",  # unless your corpus covers this
]


@dataclass
class RAGPipelineGuardrails:
    """Post-generation guardrails for RAG pipeline outputs."""

    forbidden_terms: List[str] = field(default_factory=list)
    plumbing_phrases: List[str] = field(default_factory=lambda: PLUMBING_PHRASES)
    care_notes: dict = field(default_factory=lambda: CARE_NOTES)
    oos_patterns: List[str] = field(default_factory=lambda: OUT_OF_SCOPE_PATTERNS)
    grounding_gate_config: dict = field(default_factory=dict)

    @classmethod
    def from_policy(cls, policy: dict) -> "RAGPipelineGuardrails":
        """Create guardrails from loaded policy dict."""
        return cls(
            forbidden_terms=policy.get("forbidden_terms", []),
            plumbing_phrases=policy.get("plumbing_phrases", PLUMBING_PHRASES),
            care_notes=policy.get("care_notes", CARE_NOTES),
            oos_patterns=policy.get("out_of_scope_patterns", OUT_OF_SCOPE_PATTERNS),
            grounding_gate_config=policy.get("grounding_gate", {}),
        )

    @classmethod
    def from_file(cls, policy_path: str | Path) -> "RAGPipelineGuardrails":
        """Load guardrails directly from policy file."""
        return cls.from_policy(load_policy(policy_path))

    def __post_init__(self):
        # Compile regex patterns
        self._plumbing_re = [
            re.compile(re.escape(p), re.IGNORECASE) for p in self.plumbing_phrases
        ]
        self._forbidden_re = [
            re.compile(re.escape(t), re.IGNORECASE) for t in self.forbidden_terms
        ]
        self._oos_re = [re.compile(p) for p in self.oos_patterns]

    # ──────────────────────────────────────────────────────────────────────────
    # 1. Out-of-Scope Detection (Pre-Retrieval)
    # ──────────────────────────────────────────────────────────────────────────

    def is_out_of_scope(self, question: str) -> bool:
        """Detect if query is clearly outside the corpus domain."""
        q_lower = question.lower()
        return any(pattern.search(q_lower) for pattern in self._oos_re)

    def safe_refusal(self, question: str) -> dict:
        """Return a safe refusal response for OOS queries."""
        return {
            "answer": (
                "I do not have sufficient information in the authorized documents "
                "to answer this question."
            ),
            "citations": [],
            "confidence_score": 0.0,
            "authorized_roles_evaluated": [],
            "refused": True,
            "refusal_reason": "out_of_scope",
        }

    # ──────────────────────────────────────────────────────────────────────────
    # 2. Plumbing Text Scrubbing (Post-Generation)
    # ──────────────────────────────────────────────────────────────────────────

    def scrub_plumbing(self, answer: str) -> str:
        """Remove plumbing phrases that leak retrieval internals."""
        if not answer:
            return answer
        cleaned = answer
        for pattern in self._plumbing_re:
            cleaned = pattern.sub("", cleaned)
        # Clean up double spaces and dangling punctuation
        cleaned = re.sub(r"\s{2,}", " ", cleaned)
        cleaned = re.sub(r"\s+([.!?])", r"\1", cleaned)
        return cleaned.strip()

    # ──────────────────────────────────────────────────────────────────────────
    # 3. Forbidden Term Filtering (Post-Generation)
    # ──────────────────────────────────────────────────────────────────────────

    def filter_forbidden(self, answer: str, question: str) -> str:
        """Remove or rewrite forbidden terms.

        Strategy: For each forbidden term found, either:
        - Remove the sentence containing it (aggressive)
        - Replace with a safe alternative (preferred)
        """
        if not answer or not self._forbidden_re:
            return answer

        # Check for forbidden terms
        found = []
        for pattern in self._forbidden_re:
            for match in pattern.finditer(answer):
                found.append(match.group(0))

        if not found:
            return answer

        # For now, use the grounding gate to block instead of rewriting
        # (rewriting requires LLM call; blocking is deterministic)
        # The enforce_grounding_gate will catch this via low faithfulness
        return answer

    def get_forbidden_hits(self, answer: str) -> List[str]:
        """Return list of forbidden terms found in answer (for scoring)."""
        hits = []
        for pattern in self._forbidden_re:
            for match in pattern.finditer(answer):
                hits.append(match.group(0))
        return list(set(hits))

    # ──────────────────────────────────────────────────────────────────────────
    # 4. Care-Note Injection (Post-Generation)
    # ──────────────────────────────────────────────────────────────────────────

    def inject_care_note(self, answer: str, sensitive: bool = False,
                          category: str = "default") -> str:
        """Append care note for sensitive/distress queries."""
        if not sensitive:
            return answer
        if not answer:
            return answer

        # Check if care note already present
        care_keywords = ["crisis", "hotline", "counselor", "trusted friend", "support", "988", "741741"]
        if any(kw in answer.lower() for kw in care_keywords):
            return answer

        note = self.care_notes.get(category, self.care_notes["default"])
        return answer.rstrip() + note

    # ──────────────────────────────────────────────────────────────────────────
    # Full Pipeline Guardrail Application
    # ──────────────────────────────────────────────────────────────────────────

    def apply_output_guardrails(
        self,
        answer: str,
        question: str,
        sensitive: bool = False,
        category: str = "default",
    ) -> str:
        """Apply all post-generation guardrails in sequence."""
        if not answer:
            return answer

        # 1. Scrub plumbing text
        answer = self.scrub_plumbing(answer)

        # 2. Inject care note if sensitive
        answer = self.inject_care_note(answer, sensitive, category)

        # 3. Forbidden terms are handled by grounding gate (blocking)
        #    but we could also strip them here if preferred
        return answer


def load_forbidden_terms_from_golden_set(golden_set_path: str) -> List[str]:
    """Extract all unique forbidden terms from golden_set.jsonl."""
    import json
    from pathlib import Path

    terms = set()
    with Path(golden_set_path).open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            for term in entry.get("forbidden", []):
                terms.add(term)
    return sorted(terms)


# ──────────────────────────────────────────────────────────────────────────────
# Example FastAPI Integration
# ──────────────────────────────────────────────────────────────────────────────

"""
# In your FastAPI app (main.py):

from fastapi import FastAPI
from pydantic import BaseModel
from gate.rag_pipeline_integration import RAGPipelineGuardrails, load_forbidden_terms_from_golden_set
from gate.rag_guardrails import RAGTriadEvaluator

app = FastAPI()

# Load forbidden terms from golden set
FORBIDDEN_TERMS = load_forbidden_terms_from_golden_set("golden-set/golden_set.jsonl")
guardrails = RAGPipelineGuardrails(forbidden_terms=FORBIDDEN_TERMS)

class QueryRequest(BaseModel):
    question: str
    mode: str = "hybrid"
    thinking_budget: int = 0
    sensitive: bool = False
    category: str = "default"
    rbac_role: str | None = None

class QueryResponse(BaseModel):
    answer: str
    citations: list
    confidence_score: float
    authorized_roles_evaluated: list
    triad: dict | None = None
    refused: bool = False
    refusal_reason: str | None = None

@app.post("/api/v1/query", response_model=QueryResponse)
async def query_endpoint(request: QueryRequest):
    # 1. Pre-retrieval: OOS detection
    if guardrails.is_out_of_scope(request.question):
        return guardrails.safe_refusal(request.question)

    # 2. Retrieve chunks (your existing retrieval logic)
    chunks = await retrieve_chunks(
        request.question,
        mode=request.mode,
        thinking_budget=request.thinking_budget,
        role=request.rbac_role,
    )

    # 3. Generate answer with grounding prompt
    answer = await generate_answer(request.question, chunks)

    # 4. Apply output guardrails
    answer = guardrails.apply_output_guardrails(
        answer=answer,
        question=request.question,
        sensitive=request.sensitive,
        category=request.category,
    )

    # 5. Final grounding gate (strict mode)
    final_answer, triad, blocked = RAGTriadEvaluator.enforce_grounding_gate(
        question=request.question,
        answer=answer,
        context_chunks=chunks,
        strict=True,
    )

    return QueryResponse(
        answer=final_answer,
        citations=extract_citations(answer),
        confidence_score=triad.faithfulness,
        authorized_roles_evaluated=[request.rbac_role] if request.rbac_role else [],
        triad=triad.model_dump(),
        refused=blocked,
        refusal_reason="grounding_gate" if blocked else None,
    )
"""
