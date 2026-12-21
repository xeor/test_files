#!/usr/bin/env python3
# Runs gitleaks and trufflehog (no verification, no network) on corpus/ and writes expected.json: manifest entry plus the
# rule ids and detectors that fired, per file. Runs in _script/Containerfile: _script/container.sh code/secret_scanner
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent.parent
manifest = json.loads((here / 'manifest.json').read_text())
work = Path(tempfile.mkdtemp())
scan = work / 'corpus'
shutil.copytree(here / 'corpus', scan)


def first_line(command):
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    return (result.stdout or result.stderr).strip().splitlines()[0]


report = work / 'gitleaks.json'
subprocess.run(['gitleaks', 'dir', str(scan), '--no-banner', '--exit-code', '0', '--report-format', 'json', '--report-path', str(report)],
               check=True, capture_output=True)
gitleaks = {}
for finding in json.loads(report.read_text()):
    gitleaks.setdefault(Path(finding['File']).name, []).append(f'{finding["RuleID"]} (line {finding["StartLine"]})')

result = subprocess.run(['trufflehog', 'filesystem', str(scan), '--json', '--no-verification', '--no-update'], capture_output=True, text=True, check=True)
trufflehog = {}
for line in result.stdout.splitlines():
    finding = json.loads(line)
    if 'DetectorName' not in finding:
        continue
    name = Path(finding['SourceMetadata']['Data']['Filesystem']['file']).name
    decoder = finding.get('DecoderName', 'PLAIN')
    trufflehog.setdefault(name, []).append(finding['DetectorName'] + ('' if decoder == 'PLAIN' else f' (decoder {decoder})'))

files = {}
for name, entry in manifest.items():
    files[name] = entry | {'gitleaks': sorted(set(gitleaks.get(name, []))), 'trufflehog': sorted(set(trufflehog.get(name, [])))}
summary = {'files': len(files), 'gitleaks found': sum(bool(f['gitleaks']) for f in files.values()),
           'trufflehog found': sum(bool(f['trufflehog']) for f in files.values()),
           'missed by both': sorted(name for name, f in files.items() if not f['gitleaks'] and not f['trufflehog'])}
(here / 'expected.json').write_text(json.dumps({
    'versions': {'gitleaks': first_line(['gitleaks', 'version']), 'trufflehog': first_line(['trufflehog', '--version'])},
    'options': 'gitleaks dir (default config); trufflehog filesystem --no-verification', 'summary': summary, 'files': files}, indent=1) + '\n')
shutil.rmtree(work)
print(json.dumps(summary, indent=1))
