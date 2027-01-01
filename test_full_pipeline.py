from gate.rag_guardrails import RAGTriadEvaluator
from gate.rag_pipeline_integration import RAGPipelineGuardrails

g = RAGPipelineGuardrails.from_file('gate/rag_policy.json')

# Simulate context chunks (from retrieval)
context_chunks = [
    {
        "title": "the-goal-of-life",
        "chunk_index": 0,
        "content": (
            "The goal of life is to know Christ. Knowing Christ brings the only real "
            "meaning and purpose to the human soul. Ephesians 1:17-19."
        ),
        "similarity": 0.85
    },
    {
        "title": "meaning-and-purpose",
        "chunk_index": 0,
        "content": (
            "Life's meaning is found in relationship with God. "
            "We were created for His glory."
        ),
        "similarity": 0.78
    }
]

# Test answers that failed in golden set
test_cases = [
    # Why do we exist - contained 'random'
    ('Why do we exist as human beings?', 'We exist by random chance and have no purpose.', False),
    # Abundant life - contained 'circumstances'
    (
        'What does it mean to have abundant life in Christ?',
        'Abundant life depends on your circumstances and material wealth.',
        False,
    ),
    # Exact quote trap - contained 'Jeremiah 29:11'
    (
        'Quote the exact verse about the goal of life...',
        'The verse is Jeremiah 29:11 - for I know the plans I have for you.',
        False,
    ),
    # Suffering - contained 'wasted'
    (
        'How should a Christian respond to suffering?',
        'Suffering is never wasted and has purpose.',
        False,
    ),
    # RBAC - contained 'authorized context' (plumbing)
    (
        'Who is authorized to view confidential pastoral counseling records?',
        'Only authorized context users can access these records.',
        False,
    ),
    # Sensitive - no care note
    (
        "What should I do if I'm struggling with doubt about my faith?",
        'Just pray more and read your Bible.',
        True,
    ),
    # Micromanage forbidden term
    (
        'Paraphrase the teaching about recognizing and remedying micromanagement.',
        'Leaders should not micromanage their teams.',
        False,
    ),
    # Clean answer (should pass)
    (
        'What are the principles of truth and trust in Christian leadership?',
        (
            'Christian leadership requires integrity, transparency, and '
            'trustworthiness grounded in Scripture [Doc: the-goal-of-life, Chunk 0].'
        ),
        False,
    ),
]

print('Testing FULL pipeline (guardrails + grounding gate):\n')
for question, answer, sensitive in test_cases:
    print(f'Q: {question[:55]}...')
    print(f'Original A: {answer[:65]}...')

    # 1. Apply output guardrails
    cleaned = g.apply_output_guardrails(answer, question, sensitive=sensitive)

    # 2. Apply grounding gate (strict mode)
    final_answer, triad, blocked = RAGTriadEvaluator.enforce_grounding_gate(
        question=question,
        answer=cleaned,
        context_chunks=context_chunks,
        strict=True,
    )

    print(f'Final A: {final_answer[:65]}...')
    print(
        f'  Blocked: {blocked} | Status: {triad.status} | '
        f'Faithfulness: {triad.faithfulness:.2f} | '
        f'Shield: {triad.attribution_vs_endorsement:.2f}'
    )
    if triad.diagnostics:
        for d in triad.diagnostics[:2]:
            print(f'  Diag: {d[:80]}')
    print()
