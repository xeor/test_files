#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

: > 0B
printf 'x' > 1B
printf '\n' > newline_only

dd if=/dev/zero of=1MiB bs=1024 count=1024
dd if=/dev/zero of=1MB bs=1000 count=1000

dd if=/dev/zero of=1KiB bs=1024 count=1
dd if=/dev/zero of=1KB bs=1000 count=1

# page and 16-bit boundaries, each -1/0/+1
for size in 4095 4096 4097 65535 65536 65537; do
    dd if=/dev/zero of="${size}B" bs="$size" count=1
done
