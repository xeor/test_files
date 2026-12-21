#!/bin/sh
# No findings: the control case.
set -eu
name=${1:-world}
printf 'hello, %s\n' "$name"
