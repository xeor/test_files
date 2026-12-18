#!/bin/sh
# Needs Linux tools: _script/container.sh forensic
# linux/system.journal: cloud_native/log/journald.jsonl converted to journal export format and written by
# systemd-journal-remote (file and boot ids are random per run).
# linux/core_c_hello_world_<arch>: gcore of the hello world from binary/executable/_source, stopped in main.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 - ../cloud_native/log/journald.jsonl > "$tmp/export" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    entry = json.loads(line)
    entry.setdefault('_BOOT_ID', '0000000000004000800000000000b007')
    entry.setdefault('__MONOTONIC_TIMESTAMP', str(int(entry['__REALTIME_TIMESTAMP']) - 1797490800000000))
    for key, value in entry.items():
        value = value if isinstance(value, str) else json.dumps(value)
        if '\n' in value:
            data = value.encode()
            sys.stdout.buffer.write(key.encode() + b'\n' + len(data).to_bytes(8, 'little') + data + b'\n')
        else:
            sys.stdout.write(f'{key}={value}\n')
            sys.stdout.flush()
    sys.stdout.write('\n')
    sys.stdout.flush()
PY
rm -f linux/system.journal
/usr/lib/systemd/systemd-journal-remote -o "$tmp/system.journal" - < "$tmp/export"
cp "$tmp/system.journal" linux/system.journal
journalctl --file linux/system.journal -o short-iso | head -3

arch=$(uname -m)
gcc -g -O0 -o "$tmp/hello" ../binary/executable/_source/c_hello_world.c
gdb -batch -ex 'break main' -ex run -ex "gcore $tmp/core" -ex kill "$tmp/hello"
cp "$tmp/core" "linux/core_c_hello_world_$arch"
utmpdump linux/wtmp | head -3
