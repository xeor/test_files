#!/bin/sh
# Reads data/countryinfo.csv. POSIX sh + awk
set -eu

path=${1:-data/countryinfo.csv}
tail -n +2 "$path" | tr -d '\r' | sort -t, -k2,2nr | awk -F, '
  { gsub(/;/, ", ", $4); printf "%-10s %12d  %s\n", $1, $2, $4; total += $2 }
  END { printf "%-10s %12d\n", "total", total }
'
