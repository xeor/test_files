#!/usr/bin/env python3
# Build time: downloads JSON schemas and everything they $ref, into DIR with index.json (URL -> file). Usage: fetch_schemas.py DIR URL...
import hashlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def refs(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == '$ref' and isinstance(value, str):
                yield value
            else:
                yield from refs(value)
    elif isinstance(node, list):
        for value in node:
            yield from refs(value)


target, pending, index = Path(sys.argv[1]), list(sys.argv[2:]), {}
target.mkdir(parents=True, exist_ok=True)
while pending:
    url = pending.pop()
    if url in index:
        continue
    request = urllib.request.Request(url, headers={'User-Agent': 'schema-fetch/1.0', 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            schema = json.load(response)
    except urllib.error.HTTPError as error:
        error.add_note(f'fetching {url}')
        raise
    name = hashlib.sha256(url.encode()).hexdigest()[:16] + '.json'
    (target / name).write_text(json.dumps(schema))
    index[url] = name
    for ref in refs(schema):
        absolute = urllib.parse.urldefrag(urllib.parse.urljoin(url, ref)).url
        if absolute.startswith('http') and absolute not in index:
            pending.append(absolute)
(target / 'index.json').write_text(json.dumps(index, indent=1))
print(f'{len(index)} schemas')
