#!/bin/sh
# Real reports from running tools on code/countryinfo (and code/vulnerable for linters). Runs in _script/Containerfile:
#   CONTAINER_RUN_ARGS='--cap-add PERFMON --security-opt seccomp=unconfined --security-opt label=disable' _script/container.sh code/tool_report
# The perf options are only for perf.data; without them perf fails and that is recorded in expected.json.
# Tests include one deliberate failure and a skip per runner. Output has timestamps and durations: not reproducible.
set -eu
out=$(pwd)
repo=$(cd ../.. && pwd)
work=$(mktemp -d)
results=$work/results.tsv
export PYTHONDONTWRITEBYTECODE=1 COUNTRYINFO_DATA="$repo/data/countryinfo.json" COVERAGE_FILE="$work/.coverage" GOCACHE="$work/gocache"
rm -rf python go csharp java c lint perf expected.json
mkdir -p python go csharp java c lint perf
: > "$results"

# check <name> <expected exit code> <command...>: record exit code and the last output line
check() {
    name=$1 want=$2
    shift 2
    if "$@" > "$work/check.log" 2>&1; then code=0; else code=$?; fi
    last=$(grep -v '^[[:space:]]*$' "$work/check.log" | tail -n 1 | tr '\t' ' ')
    printf '%s\t%s\t%s\t%s\n' "$name" "$want" "$code" "$last" >> "$results"
    if [ "$code" != "$want" ]; then
        printf '=== %s: exit %s, expected %s; log tail:\n' "$name" "$code" "$want" >&2
        tail -n 60 "$work/check.log" >&2
    fi
}

cd "$repo"

# --- Python: JUnit XML, TAP, lcov, Cobertura
check pytest 1 pytest -p no:cacheprovider code/tool_report/_script/tests/test_countryinfo.py \
    --junitxml="$out/python/junit.xml" --tap-combined --tap-outdir="$out/python" \
    --cov=code/countryinfo/python --cov-branch --cov-report=lcov:"$out/python/lcov.info" --cov-report=xml:"$out/python/cobertura.xml"

# --- Go: test2json, coverage profile, pprof CPU profile, collapsed stacks, perf.data
cp code/countryinfo/go/countryinfo.go code/countryinfo/go/go.mod code/tool_report/_script/tests/countryinfo_test.go "$work/"
mkdir "$work/go" && mv "$work/countryinfo.go" "$work/go.mod" "$work/countryinfo_test.go" "$work/go/"
cd "$work/go"
if go test -json -coverprofile="$out/go/coverage.out" . > "$out/go/test.json" 2> "$work/check.log"; then code=0; else code=$?; fi
printf 'go_test\t1\t%s\t%s\n' "$code" "$(tail -n 1 "$out/go/test.json" | tr '\t' ' ')" >> "$results"
go test -c -o countryinfo.test .
check go_cpu_profile 0 env COUNTRYINFO_PROFILE=1 ./countryinfo.test -test.run '^TestProfileLoad$' -test.cpuprofile "$out/go/cpu.pprof"
go tool pprof -traces countryinfo.test "$out/go/cpu.pprof" > "$work/traces.txt"
python3 - "$work/traces.txt" "$out/go/cpu.collapsed" <<'PY'
import collections, re, sys
# pprof -traces blocks: "-----+----" separator, first line "<value><unit>   <leaf>", then one caller per line
stacks, frames, value = collections.Counter(), [], None
for line in open(sys.argv[1]):
    if line.startswith('-----'):
        if frames:
            stacks[';'.join(reversed(frames))] += value
        frames, value = [], None
        continue
    match = re.match(r'\s+([\d.]+)(ns|us|µs|ms|s)\s+(\S.*)$', line)
    if match:
        scale = {'ns': 1e-6, 'us': 1e-3, 'µs': 1e-3, 'ms': 1, 's': 1000}[match[2]]
        value, frames = round(float(match[1]) * scale / 10), [match[3].strip()]
    elif value is not None and line.strip():
        frames.append(line.strip())
if frames:
    stacks[';'.join(reversed(frames))] += value
with open(sys.argv[2], 'w') as handle:
    for stack, count in sorted(stacks.items()):
        handle.write(f'{stack} {count}\n')
PY
echo "perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid)" >&2
check perf_record 0 env COUNTRYINFO_PROFILE=1 perf record -e cpu-clock:u -F 499 -g -o "$out/perf/perf.data" -- ./countryinfo.test -test.run '^TestProfileLoad$'
if [ -s "$out/perf/perf.data" ]; then
    perf script -i "$out/perf/perf.data" > "$work/perf.script" 2> /dev/null
    python3 - "$work/perf.script" "$out/perf/perf.collapsed" <<'PY'
import collections, sys
# perf script: header line per sample, then "\t<addr> <symbol> (<dso>)" frames leaf first, blank line between samples
stacks, comm, frames = collections.Counter(), None, []
for line in open(sys.argv[1]).read().splitlines() + ['']:
    if not line.strip():
        if comm:
            stacks[';'.join([comm, *reversed(frames)])] += 1
        comm, frames = None, []
    elif line[0] in ' \t':
        parts = line.split(None, 1)
        frames.append(parts[1].rsplit(' (', 1)[0].split('+0x')[0] if len(parts) > 1 else parts[0])
    else:
        comm, frames = line.split()[0], []
with open(sys.argv[2], 'w') as handle:
    for stack, count in sorted(stacks.items()):
        handle.write(f'{stack} {count}\n')
PY
else
    rm -f "$out/perf/perf.data"
fi

# --- C: compile_commands.json (clang -MJ) and Chrome trace JSON (clang -ftime-trace)
cd "$repo"
check clang 0 clang -O2 -MJ "$work/countryinfo.o.json" -ftime-trace -ftime-trace-granularity=50 -c code/countryinfo/c/countryinfo.c -o "$work/countryinfo.o"
{ printf '[\n'; sed '$ s/,[[:space:]]*$//' "$work/countryinfo.o.json"; printf ']\n'; } > "$out/c/compile_commands.json"
mv "$work/countryinfo.json" "$out/c/countryinfo.time-trace.json"

# --- Java: JaCoCo XML
javac -g -d "$work/classes" code/countryinfo/java/CountryInfo.java
check java_run 0 java -javaagent:/opt/jacoco/jacocoagent.jar=destfile="$out/java/jacoco.exec" -cp "$work/classes" CountryInfo
check jacoco_report 0 java -jar /opt/jacoco/jacococli.jar report "$out/java/jacoco.exec" --classfiles "$work/classes" \
    --sourcefiles code/countryinfo/java --xml "$out/java/jacoco.xml" --csv "$out/java/jacoco.csv"

# --- C#: TRX from dotnet test (MSTest)
check dotnet_test 1 dotnet test /opt/csharp-tests --no-restore -p:CountryInfoSource="$repo/code/countryinfo/csharp/CountryInfo.cs" \
    --logger 'trx;LogFileName=results.trx' --results-directory "$work/trx"
cp "$work/trx/results.trx" "$out/csharp/results.trx"

# --- Linters: Checkstyle XML (ShellCheck), GitLab Code Quality / CodeClimate (ruff), GitLab SAST (semgrep)
check shellcheck 1 sh -c "shellcheck -f checkstyle code/countryinfo/sh/countryinfo.sh code/countryinfo/bash/countryinfo.bash code/syntax_error/syntax_error.sh code/syntax_error/syntax_error.bash > '$out/lint/shellcheck.checkstyle.xml'"
check ruff 1 sh -c "ruff check --no-cache --select E,F,B,S --output-format gitlab code/vulnerable/python > '$out/lint/ruff.codeclimate.json'"
check semgrep 0 semgrep scan --metrics=off --disable-version-check --config cloud_native/policy/semgrep/rules.yaml --gitlab-sast \
    --output "$out/lint/semgrep.gitlab-sast.json" code/vulnerable

# --- results
cd "$out"
python3 - "$results" expected.json "$(pytest --version 2>&1 | head -n 1)" "$(go version)" "$(clang --version | head -n 1)" \
    "$(java -version 2>&1 | head -n 1)" "jacoco $(cat /opt/jacoco/VERSION)" "dotnet $(dotnet --version)" "$(shellcheck --version | sed -n 's/^version: /shellcheck /p')" \
    "$(ruff --version)" "semgrep $(semgrep --version --disable-version-check 2>/dev/null)" "$(perf version)" <<'PY'
import json, pathlib, sys
results_path, expected_path, *versions = sys.argv[1:]
results, wrong = {}, []
for line in open(results_path):
    name, want, code, last = line.rstrip('\n').split('\t')
    results[name] = {'expected exit code': int(want), 'exit code': int(code), 'last line': last}
    if want != code:
        wrong.append(name)
files = sorted(str(path) for path in pathlib.Path('.').rglob('*') if path.is_file() and '_script' not in path.parts and path.name != 'expected.json')
pathlib.Path(expected_path).write_text(json.dumps({'versions': versions, 'runs': results, 'not as expected': wrong, 'files': files}, indent=1) + '\n')
print(json.dumps(results, indent=1))
if wrong:
    print(f'not as expected: {wrong}', file=sys.stderr)
PY
rm -rf "$work"
