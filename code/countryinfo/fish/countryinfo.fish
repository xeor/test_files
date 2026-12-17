#!/usr/bin/env fish
# Reads data/countryinfo.csv
set -l path data/countryinfo.csv
set -q argv[1]; and set path $argv[1]

set -l total 0
for line in (tail -n +2 $path | tr -d '\r' | sort -t, -k2,2nr)
    set -l fields (string split , -- $line)
    set total (math $total + $fields[2])
    printf '%-10s %12d  %s\n' $fields[1] $fields[2] (string replace -a ';' ', ' -- $fields[4])
end
printf '%-10s %12d\n' total $total
