#!/usr/bin/env python3
# Runs in _script/Containerfile (_script/container.sh code) and writes expected.json for:
#   build/       each build system builds and runs greet (Bazel and Nix are only parsed: they need network)
#   shellcheck/  ShellCheck codes per script, compared with the "Targets SC..." comment in each
#   sql/         sqlglot parse of every file with every dialect; sqlite.sql and duckdb.sql also run in SQLite and DuckDB
#   regex/       every pattern in patterns.json compiled and matched by Python re, regex, RE2, JS (u and v flags), Perl, grep -E
import ast
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import warnings
from importlib.metadata import version
from pathlib import Path

import duckdb
import re2
import regex
import sqlglot

code = Path(__file__).resolve().parent.parent
TIMEOUT = 120


def run(command, cwd=None, stdin=None):
    try:
        result = subprocess.run(command, cwd=cwd, input=stdin, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return {'exit code': None, 'last line': f'timeout after {TIMEOUT} s'}
    lines = [line for line in (result.stdout + result.stderr).splitlines() if line.strip()]
    return {'exit code': result.returncode, 'last line': lines[-1] if lines else ''}


def tool_version(command):
    output = subprocess.run(command, capture_output=True, text=True).stdout or ''
    return output.strip().splitlines()[0] if output.strip() else ''


def write(directory, data):
    (code / directory / 'expected.json').write_text(json.dumps(data, indent=1, ensure_ascii=False) + '\n')


def check_build():
    work = Path(tempfile.mkdtemp()) / 'build'
    shutil.copytree(code / 'build', work, ignore=shutil.ignore_patterns('out', 'expected.json'))
    steps = {
        'make run': ['make', 'run'],
        'cmake configure': ['cmake', '--preset', 'default'],
        'cmake build': ['cmake', '--build', '--preset', 'default'],
        'ctest': ['ctest', '--preset', 'default'],
        'cmake shared build': ['sh', '-c', 'cmake --preset shared && cmake --build --preset shared && ./out/cmake-shared/greet shared'],
        'meson setup': ['meson', 'setup', 'out/meson'],
        'meson compile': ['meson', 'compile', '-C', 'out/meson'],
        'meson test': ['meson', 'test', '-C', 'out/meson'],
        'just run': ['just', 'run'],
        'nix parse default.nix': ['nix-instantiate', '--parse', 'default.nix'],
        'nix parse flake.nix': ['nix-instantiate', '--parse', 'flake.nix'],
    }
    results = {name: run(command, cwd=work) for name, command in steps.items()}
    for name in ('MODULE.bazel', 'BUILD.bazel'):
        try:
            ast.parse((work / name).read_text())
            results[f'starlark parse {name}'] = {'exit code': 0, 'last line': 'parsed as Python syntax (Bazel itself needs network)'}
        except SyntaxError as error:
            results[f'starlark parse {name}'] = {'exit code': 1, 'last line': str(error)}
    shutil.rmtree(work.parent)
    wrong = [name for name, result in results.items() if result['exit code'] != 0]
    versions = [tool_version(command) for command in (['make', '--version'], ['cmake', '--version'], ['meson', '--version'],
                                                       ['just', '--version'], ['nix-instantiate', '--version'], ['cc', '--version'])]
    write('build', {'versions': versions, 'steps': results, 'failed': wrong})
    return wrong


def check_shellcheck():
    results, wrong = {}, []
    for path in sorted((code / 'shellcheck').iterdir()):
        if path.suffix not in ('.sh', '.bash'):
            continue
        targets = sorted(set(re.findall(r'SC\d{4}', ' '.join(re.findall(r'^# Targets (.*)$', path.read_text(), re.M)))))
        output = subprocess.run(['shellcheck', '-f', 'json1', path.name], cwd=path.parent, capture_output=True, text=True)
        comments = json.loads(output.stdout)['comments']
        found = sorted({f'SC{comment["code"]}' for comment in comments})
        missing = sorted(set(targets) - set(found))
        results[path.name] = {'targets': targets, 'found': found, 'missing': missing,
                              'findings': [{'line': c['line'], 'code': f'SC{c["code"]}', 'level': c['level'], 'message': c['message']} for c in comments]}
        if missing or (not targets and found):
            wrong.append(path.name)
    shellcheck_version = re.search(r'^version: (.*)$', subprocess.run(['shellcheck', '--version'], capture_output=True, text=True).stdout, re.M)[1]
    write('shellcheck', {'version': shellcheck_version, 'scripts': results, 'not as expected': wrong})
    return wrong


SQL_DIALECTS = {'postgres.sql': 'postgres', 'mysql.sql': 'mysql', 'sqlite.sql': 'sqlite', 'tsql.sql': 'tsql', 'oracle.sql': 'oracle',
                'bigquery.sql': 'bigquery', 'snowflake.sql': 'snowflake', 'duckdb.sql': 'duckdb', 'clickhouse.sql': 'clickhouse',
                'spark.sql': 'spark'}


def check_sql():
    results, wrong = {}, []
    for name, own in SQL_DIALECTS.items():
        text = (code / 'sql' / name).read_text()
        parsed = {}
        for dialect in SQL_DIALECTS.values():
            try:
                statements = [statement for statement in sqlglot.parse(text, read=dialect) if statement is not None]
                unparsed = sum(isinstance(statement, sqlglot.exp.Command) for statement in statements)
                parsed[dialect] = f'ok, {len(statements)} statements' + (f', {unparsed} kept as unparsed Command' if unparsed else '')
            except sqlglot.errors.SqlglotError as error:
                parsed[dialect] = f'{type(error).__name__}: {str(error).splitlines()[0]}'
        results[name] = {'dialect': own, 'sqlglot parse by reader dialect': parsed}
        if not parsed[own].startswith('ok'):
            wrong.append(f'{name} sqlglot {own}')
    engines = {}
    connection = sqlite3.connect(':memory:')
    try:
        connection.executescript((code / 'sql/sqlite.sql').read_text())
        engines['sqlite.sql in SQLite'] = f'ok, SQLite {sqlite3.sqlite_version}'
    except sqlite3.Error as error:
        engines['sqlite.sql in SQLite'] = f'{type(error).__name__}: {error}'
        wrong.append('sqlite.sql in SQLite')
    try:
        duckdb.connect().execute((code / 'sql/duckdb.sql').read_text())
        engines['duckdb.sql in DuckDB'] = f'ok, DuckDB {duckdb.__version__}'
    except duckdb.Error as error:
        engines['duckdb.sql in DuckDB'] = f'{type(error).__name__}: {error}'
        wrong.append('duckdb.sql in DuckDB')
    write('sql', {'sqlglot': version('sqlglot'), 'files': results, 'engines': engines, 'not as expected': wrong})
    return wrong


JS = r'''
const patterns = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
const out = {};
for (const flags of ['u', 'v']) {
  out[flags] = patterns.map(({pattern, subject}) => {
    let compiled;
    try { compiled = new RegExp(pattern, flags); } catch (error) { return {compiles: false, error: error.message}; }
    const match = compiled.exec(subject);
    return {compiles: true, match: match ? match[0] : null};
  });
}
console.log(JSON.stringify(out));
'''
PERL = r'''
use strict; use warnings; use JSON::PP;
local $/; open my $fh, '<', $ARGV[0] or die; my $patterns = JSON::PP->new->utf8->decode(<$fh>);
my @out;
for my $p (@$patterns) {
  my $re = eval { my $pattern = $p->{pattern}; no warnings; qr/$pattern/ };
  if (!defined $re) { (my $e = $@) =~ s/ at .*//s; push @out, {compiles => JSON::PP::false, error => $e}; next; }
  my $subject = $p->{subject};
  push @out, {compiles => JSON::PP::true, match => ($subject =~ $re ? $& : undef)};
}
print JSON::PP->new->utf8->canonical->encode(\@out);
'''


def python_engine(compile_function, error_types, pattern, subject):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            compiled = compile_function(pattern)
        except error_types as error:
            return {'compiles': False, 'error': str(error)}
    match = compiled.search(subject)
    result = {'compiles': True, 'match': match.group(0) if match else None}
    if caught:
        result['warning'] = f'{caught[0].category.__name__}: {caught[0].message}'
    return result


def grep_ere(pattern, subject):
    result = subprocess.run(['grep', '-E', '-o', '-m', '1', '-e', pattern], input=subject, capture_output=True, text=True, timeout=TIMEOUT)
    if result.returncode == 2:
        return {'compiles': False, 'error': result.stderr.strip()}
    return {'compiles': True, 'match': result.stdout.splitlines()[0] if result.stdout else None}


def check_regex():
    path = code / 'regex/patterns.json'
    patterns = json.loads(path.read_text())
    script_dir = Path(tempfile.mkdtemp())
    (script_dir / 'regex.js').write_text(JS)
    (script_dir / 'regex.pl').write_text(PERL)
    js = json.loads(subprocess.run(['node', str(script_dir / 'regex.js'), str(path)], capture_output=True, text=True, check=True).stdout)
    perl = json.loads(subprocess.run(['perl', str(script_dir / 'regex.pl'), str(path)], capture_output=True, text=True, check=True).stdout)
    shutil.rmtree(script_dir)
    re2_options = re2.Options()
    re2_options.log_errors = False
    results = {}
    for index, item in enumerate(patterns):
        pattern, subject = item['pattern'], item['subject']
        results[item['name']] = {
            'python re': python_engine(re.compile, (re.error,), pattern, subject),
            'python regex': python_engine(regex.compile, (regex.error,), pattern, subject),
            'RE2': python_engine(lambda p: re2.compile(p, options=re2_options), (re2.error,), pattern, subject),
            'JS u': js['u'][index],
            'JS v': js['v'][index],
            'Perl': perl[index],
            'grep -E (line based)': grep_ere(pattern, subject),
        }
    write('regex', {'versions': {'python': sys.version.split()[0], 'regex': version('regex'), 'google-re2': version('google-re2'),
                                 'node': tool_version(['node', '--version']), 'perl': tool_version(['perl', '-e', 'print $^V']),
                                 'grep': tool_version(['grep', '--version'])},
                    'search semantics': 'first match anywhere in the subject; match is the matched text, null for no match',
                    'patterns': results})
    return []


if __name__ == '__main__':
    wrong = check_build() + check_shellcheck() + check_sql() + check_regex()
    if wrong:
        sys.exit(f'not as expected: {wrong}')
    print('all as expected')
