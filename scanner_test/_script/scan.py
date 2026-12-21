#!/usr/bin/env python3
# Runs in _script/Containerfile (_script/container.sh scanner_test): adds antivirus/carrier/eicar.rar, scans antivirus/ with ClamAV
# (official database, default limits), checks the YARA, ClamAV and Sigma rules in detection/ against their files, writes expected.json.
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

root = Path(__file__).resolve().parent.parent
antivirus, detection = root / 'antivirus', root / 'detection'
MTIME = 1372032000


def output(command, cwd=root):
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True).stdout


def add_rar():
    with tempfile.TemporaryDirectory() as work:
        source = Path(work) / 'eicar.com'
        source.write_bytes((antivirus / 'eicar.com').read_bytes())
        os.utime(source, (MTIME, MTIME))
        target = antivirus / 'carrier/eicar.rar'
        target.unlink(missing_ok=True)
        subprocess.run(['rar', 'a', '-idq', '-tl', '-ep', str(target), str(source)], check=True)


SPEC = {'eicar_whitespace_to_128_bytes.com': True, 'eicar_whitespace_to_129_bytes.com': False, 'eicar_trailing_data.com': False,
        'eicar_leading_byte.com': False, 'eicar_lowercase.com': False}


def per_spec(path):
    if path.parent.name == 'spec':
        return 'detect' if SPEC[path.name] else 'must not detect'
    if 'p4ssw0rd' in path.name:
        return 'encrypted: only visible with the password'
    return 'detect'


def clamscan():
    lines = output(['clamscan', '-r', '--no-summary', 'antivirus']).splitlines()
    results = {}
    for line in lines:
        name, _, verdict = line.rpartition(': ')
        results[name] = verdict.removesuffix(' FOUND')
    files = {}
    for path in sorted(antivirus.rglob('*')):
        if path.is_file():
            relative = str(path.relative_to(root))
            files[relative] = {'per EICAR spec': per_spec(path), 'clamscan': results.get(relative, 'no result')}
    return files


def yara():
    lines = output(['yara', '-s', 'detection/yara/test_files.yar', 'detection/yara']).splitlines()
    matched = sorted({line.split()[1] for line in lines if line.startswith('test_files_canary ')})
    return {'matched files': matched, 'expected': ['detection/yara/match.txt'], 'as expected': matched == ['detection/yara/match.txt']}


def clamav_custom():
    text = output(['clamscan', '--no-summary', '-d', 'detection/clamav/test_files.ndb', '-d', 'detection/clamav/test_files.hdb',
                   'detection/clamav/match.txt', 'detection/yara/no_match.txt'])
    return {'output': text.strip().splitlines(), 'expected': 'match.txt FOUND (TestFiles.Canary.Body-1 or Hash-1), no_match.txt OK'}


def sigma():
    rules = SigmaCollection.from_yaml((detection / 'sigma/test_files_canary.yml').read_text())
    query = sqliteBackend().convert(rules)[0]
    events = [json.loads(line) for line in (detection / 'sigma/match.jsonl').read_text().splitlines()]
    columns = sorted({key for event in events for key in event})
    connection = sqlite3.connect(':memory:')
    connection.execute(f'CREATE TABLE logs ({", ".join(columns)})')
    for event in events:
        connection.execute(f'INSERT INTO logs VALUES ({", ".join("?" for _ in columns)})', [event.get(column) for column in columns])
    runnable = re.sub(r'FROM\s+\S+', 'FROM logs', query, count=1)
    rows = connection.execute(runnable).fetchall()
    process_ids = [dict(zip(columns, row))['ProcessId'] for row in rows]
    return {'sqlite query': query, 'matched ProcessId': process_ids, 'expected': [4242]}


if __name__ == '__main__':
    add_rar()
    files = clamscan()
    results = {'yara': yara(), 'clamav custom signatures': clamav_custom(), 'sigma (pySigma sqlite backend)': sigma()}
    wrong = [name for name, entry in files.items()
             if (entry['per EICAR spec'] == 'detect') != (entry['clamscan'] not in ('OK', 'no result'))]
    versions = {'clamav': output(['clamscan', '--version']).strip(), 'yara': output(['yara', '--version']).strip(),
                'rar': output(['rar']).strip().splitlines()[0], 'pysigma': output(['pip', 'show', 'pysigma']).split('\n')[1]}
    notes = {'antivirus/carrier/eicar.rar': "Debian's clamav without the non-free libclamunrar does not open RAR",
             'antivirus/carrier/eicar_attachment.pdf': 'valid PDF (pypdf and pikepdf extract the 68-byte attachment), ClamAV does not detect it'}
    (root / 'expected.json').write_text(json.dumps({'versions': versions, 'antivirus': files, 'detection': results,
                                                    'clamscan differs from the EICAR spec': wrong, 'notes': notes}, indent=1) + '\n')
    print(json.dumps({'clamscan differs from the EICAR spec': wrong} | results, indent=1))
