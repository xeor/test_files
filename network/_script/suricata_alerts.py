#!/usr/bin/env python3
# Replays every capture in network/pcap through Suricata with ET Open and writes the alerts per file to pcap/suricata_alerts.json.
# One run in directory mode (rules load once) over copies named by index; eve's pcap_filename maps each alert back to its capture.
# Flow state can carry across files in this mode; captures reuse addresses, so a few alerts may depend on the order (by index).
# Unix-socket mode was dropped: pcap-file failed with pthread_create EAGAIN under podman despite no pids/memory limit.
# Runs in the network/_script/Containerfile image: _script/container.sh network
import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

pcap_dir = Path(__file__).resolve().parent.parent / 'pcap'
RULES = Path('/var/lib/suricata/rules/suricata.rules')
SUFFIXES = {'.pcap', '.pcapng'}


def eve_output_index():
    config = subprocess.run(['suricata', '--dump-config'], capture_output=True, text=True, check=True).stdout
    indexes = {match[1] for line in config.splitlines() if (match := re.match(r'outputs\.(\d+)\.eve-log(?:[.\s]|$)', line))}
    if len(indexes) != 1:
        raise RuntimeError(f'expected one eve-log output in suricata.yaml, found {sorted(indexes)}')
    return indexes.pop()


def engine_error(line, inputs, names):
    """Suricata's error line with the temporary copy's path replaced by the capture's name."""
    for copy, name in names.items():
        line = line.replace(str(inputs / copy), name)
    return line


def main():
    captures = sorted(path for path in pcap_dir.rglob('*') if path.suffix in SUFFIXES and path.is_file())
    work = Path(tempfile.mkdtemp())
    inputs, logs = work / 'in', work / 'log'
    inputs.mkdir()
    logs.mkdir()
    names = {}
    for number, capture in enumerate(captures):
        copy = inputs / f'{number:03}{capture.suffix}'
        shutil.copyfile(capture, copy)
        names[copy.name] = str(capture.relative_to(pcap_dir))
    eve = eve_output_index()
    result = subprocess.run(['suricata', '-r', str(inputs), '-S', str(RULES), '-k', 'none', '-l', str(logs), '--runmode', 'single',
                             '--set', f'outputs.{eve}.eve-log.pcap-file=true'], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f'suricata exit {result.returncode}: {result.stderr[-3000:]}')
    version = subprocess.run(['suricata', '-V'], capture_output=True, text=True, check=True).stdout.strip()

    alerts = {name: Counter() for name in names.values()}
    for line in (logs / 'eve.json').read_text().splitlines():
        event = json.loads(line)
        if event.get('event_type') == 'alert':
            alerts[names[Path(event['pcap_filename']).name]][f"{event['alert']['signature_id']} {event['alert']['signature']}"] += 1
    errors = sorted({engine_error(line.strip(), inputs, names) for line in result.stderr.splitlines() if line.startswith('E:')})
    output = {'suricata': version, 'rules': f'ET Open via suricata-update, fetched {(RULES.parent / "fetched").read_text().strip()}',
              'mode': 'one directory run (-r), files in path order; flow state can carry across files',
              'alerts': {name: dict(sorted(counter.items())) for name, counter in alerts.items()},
              'engine errors': errors}
    (pcap_dir / 'suricata_alerts.json').write_text(json.dumps(output, indent=1, sort_keys=True) + '\n')
    fired = {name: list(found) for name, found in output['alerts'].items() if found}
    print(json.dumps(fired, indent=1))
    print(f'{len(captures)} captures, {len(fired)} with alerts, {len(errors)} engine errors')


if __name__ == '__main__':
    main()
