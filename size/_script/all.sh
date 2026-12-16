#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

: > 0B

dd if=/dev/zero of=1MiB bs=1024 count=1024
dd if=/dev/zero of=1MB bs=1000 count=1000

dd if=/dev/zero of=1KiB bs=1024 count=1
dd if=/dev/zero of=1KB bs=1000 count=1
