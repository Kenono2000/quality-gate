from gate.rag_pipeline_integration import RAGPipelineGuardrails

g = RAGPipelineGuardrails.from_file('gate/rag_policy.json')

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
            'trustworthiness grounded in Scripture.'
        ),
        False,
    ),
]

print('Testing guardrails:')
for question, answer, sensitive in test_cases:
    print(f'\nQ: {question[:50]}...')
    print(f'A: {answer[:60]}...')

    # Check OOS
    oos = g.is_out_of_scope(question)
    print(f'  OOS: {oos}')

    # Check forbidden
    forbidden_hits = g.get_forbidden_hits(answer)
    print(f'  Forbidden: {forbidden_hits}')

    # Check plumbing
    plumbing_hits = []
    for p in g.plumbing_phrases:
        if p.lower() in answer.lower():
            plumbing_hits.append(p)
    print(f'  Plumbing: {plumbing_hits}')

    # Apply guardrails
    cleaned = g.apply_output_guardrails(answer, question, sensitive=sensitive)
    print(f'  Cleaned: {cleaned[:80]}...')
