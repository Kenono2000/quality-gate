import json
from pathlib import Path

with Path('golden_set.jsonl').open('r', encoding='utf-8') as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if 'micromanage' in obj.get('query', '').lower():
            print(json.dumps(obj, indent=2))
            break
