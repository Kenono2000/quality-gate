import json
from pathlib import Path

terms = set()
with Path('golden_set.jsonl').open('r', encoding='utf-8') as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        entry = json.loads(line)
        for term in entry.get('forbidden', []):
            terms.add(term)

print('FORBIDDEN_TERMS = [')
for t in sorted(terms):
    print(f'    "{t}",')
print(']')