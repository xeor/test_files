#!/usr/bin/env python3
import json
import sys
from pathlib import Path

path = Path(sys.argv[1] if len(sys.argv) > 1 else 'data/countryinfo.json')
data = json.loads(path.read_text())

rows = sorted(data.items(), key=lambda item: item[1]['population'], reverse=True)
for name, info in rows:
    print(f"{name:<10} {info['population']:>12}  {', '.join(info['languages'])}")
print(f"{'total':<10} {sum(info['population'] for _, info in rows):>12}")
