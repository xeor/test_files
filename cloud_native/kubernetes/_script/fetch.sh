#!/bin/sh
# fetch URL CHECKSUM_LIST_URL: download into the current directory and check against the release's sha256 list
set -eu
file=$(basename "$1")
curl -fsSLO "$1"
curl -fsSL "$2" | grep -E "[ *]$file\$" | sed 's/ \*/  /' | sha256sum -c -
