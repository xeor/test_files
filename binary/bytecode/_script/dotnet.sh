#!/bin/sh
# Hello.dll (IL, net10.0, deterministic, embedded portable PDB) and its runtimeconfig, built twice; checks in dotnet_expected.json.
# Runs in _script/Containerfile: _script/container.sh binary/bytecode sh _script/dotnet.sh
set -eu
root=$(pwd)
work=$(mktemp -d)
for run in a b; do
    cp -R _source/dotnet "$work/src_$run"
    dotnet build "$work/src_$run/Hello.csproj" -c Release -o "$work/$run" -p:PathMap="$work/src_$run=/src" > "$work/build_$run.log" 2>&1 \
        || { cat "$work/build_$run.log"; exit 1; }
done
cp "$work/a/Hello.dll" Hello.dll
cp "$work/a/Hello.runtimeconfig.json" Hello.runtimeconfig.json
same=$(cmp -s "$work/a/Hello.dll" "$work/b/Hello.dll" && echo true || echo false)
output=$(dotnet Hello.dll)
printf '{\n "sdk": "%s",\n "reproducible": %s,\n "dotnet Hello.dll": "%s"\n}\n' "$(dotnet --version)" "$same" "$output" > dotnet_expected.json
cat dotnet_expected.json
rm -rf "$work"
