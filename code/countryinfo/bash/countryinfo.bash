#!/usr/bin/env bash
# Reads data/countryinfo.csv
set -euo pipefail

path=${1:-data/countryinfo.csv}
total=0
while IFS=, read -r name population _ languages; do
  total=$((total + population))
  printf '%-10s %12d  %s\n' "$name" "$population" "${languages//;/, }"
done < <(tail -n +2 "$path" | tr -d '\r' | sort -t, -k2,2nr)
printf '%-10s %12d\n' total "$total"
