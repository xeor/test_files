#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["regex", "wcwidth", "google-re2"]
# ///
# Plain text that breaks truncation, alignment, sorting, case mapping and line splitting, plus ReDoS patterns.
# expected.json: Python (regex \X, wcwidth, str methods) next to Node/ICU (Intl.Segmenter, Intl.Collator, locale case
# mapping) via `mise exec node@26`; ReDoS per engine (re, regex, RE2, V8) with a 2 s limit per run.
import json
import subprocess
import sys
import unicodedata
from importlib.metadata import version
from pathlib import Path

import regex
import wcwidth

out = Path(__file__).resolve().parent.parent
NODE = ['mise', 'exec', 'node@26', '--', 'node']
TIMEOUT = 2

GRAPHEMES = {
    'flag NO': '\U0001F1F3\U0001F1F4',
    'three regional indicators': '\U0001F1F3\U0001F1F4\U0001F1F8',
    'subdivision flag Scotland (tag sequence)': '\U0001F3F4\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074\U000E007F',
    'rainbow flag (ZWJ)': '\U0001F3F3\ufe0f\u200d\U0001F308',
    'ZWJ family': '\U0001F468\u200d\U0001F469\u200d\U0001F467\u200d\U0001F466',
    'ZWJ couple with skin tones': '\U0001F469\U0001F3FD\u200d\U0001F91D\u200d\U0001F468\U0001F3FB',
    'skin tone modifiers': '\U0001F44D\U0001F3FB\U0001F44D\U0001F3FF',
    'lone skin tone modifier': '\U0001F3FD',
    'keycap': '#\ufe0f\u20e3',
    'text vs emoji presentation': '❤\ufe0e ❤\ufe0f',
    'combining stack': 'e\u0301\u0302\u0303\u0304',
    'Hangul jamo': '각',
    'Devanagari conjunct (GB9c, Unicode 15.1)': 'क\u094dषि',
    'Thai': 'กำ',
}
WIDTHS = {
    'ASCII': 'abc',
    'CJK ideographs': '日本語',
    'fullwidth Latin': 'ＡＢＣ１２３',
    'halfwidth katakana': 'ｶﾀｶﾅ',
    'Hangul': '한국어',
    'ambiguous width': '°±×÷Ω①─│¶§',
    'emoji': '\U0001F600\U0001F44D\U0001F3FD',
    'combining': 'e\u0301',
    'zero width': 'a\u200bb\u2060c',
}
BIDI = {
    'LRI..PDI around Arabic': 'user \u2066مرحبا\u2069 joined',
    'RLI..PDI around Latin in Hebrew': 'שלום \u2067abc 123\u2069 עולם',
    'FSI..PDI': 'name: \u2068שלום\u2069 (3 points)',
    'unterminated RLI': 'a \u2067abc and no PDI',
    'PDI without opener': 'a \u2069 b',
    'RLO without PDF': 'file \u202egnp.exe',
    'LRM and RLM': 'a\u200eb\u200fc',
    'Hebrew with parentheses (mirrored)': 'שלום (עולם) [1]',
    'Arabic with digits': 'العدد 123 و ٤٥٦',
}
WORDS = ['zebra', 'Ærlig', 'ærlig', 'øl', 'ål', 'aa', 'Aaron', 'ä', 'ö', 'Öl', 'Straße', 'Strasse', 'strasse', 'İstanbul', 'Istanbul',
         'ılık', 'ilik', 'côte', 'coté', 'cote', 'côté', 'résumé', 'resume', 'Resume', '10', '2', '1', 'a-b', 'ab', 'a b', 'Ab']
LOCALES = [['root', 'und', {}], ['en', 'en', {}], ['en numeric', 'en', {'numeric': True}], ['nb', 'nb', {}], ['da', 'da', {}],
           ['sv', 'sv', {}], ['de', 'de', {}], ['de phonebook', 'de-u-co-phonebk', {}], ['tr', 'tr', {}], ['fr-CA', 'fr-CA', {}]]
CASE = ['i', 'I', 'ı', 'İ', 'ß', 'ẞ', 'ﬁ', 'ǅ', 'ΟΔΟΣ', 'Σ']
TABS = ['a\tb', 'ab\tc', 'abcdefgh\ti', '\tindented', '  \tspaces then tab', 'x\t\ty', '日本\tCJK before tab']
REDOS = {
    'nested quantifier': (r'^(a+)+$', 'a', 32, '!'),
    'overlapping alternation': (r'^(a|aa)+$', 'a', 40, '!'),
    'optional inside repetition': (r'^(a|a?)+$', 'a', 32, '!'),
    'word with optional space': (r'^(\w+\s?)*$', 'a', 32, '!'),
    'email (OWASP)': (r'^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$', 'a', 32, '!'),
    'trailing whitespace, unanchored search (Stack Overflow 2016)': (r'\s+$', ' ', 50000, 'x'),
    'linear control': (r'^a+$', 'a', 100000, '!'),
}

NODE_JS = r'''
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const seg = new Intl.Segmenter('en', {granularity: 'grapheme'});
const out = {versions: {node: process.versions.node, icu: process.versions.icu, unicode: process.versions.unicode}};
out.graphemes = Object.fromEntries(Object.entries(input.graphemes).map(([k, s]) => [k, [...seg.segment(s)].length]));
out.collation = Object.fromEntries(input.locales.map(([label, loc, opts]) => [label, [...input.words].sort(new Intl.Collator(loc, opts).compare)]));
out.case = Object.fromEntries(input.case.map(s => [s, {
  toUpperCase: s.toUpperCase(), toLowerCase: s.toLowerCase(),
  'toLocaleUpperCase(tr)': s.toLocaleUpperCase('tr'), 'toLocaleLowerCase(tr)': s.toLocaleLowerCase('tr')}]));
process.stdout.write(JSON.stringify(out));
'''
NODE_REDOS = 'const [p, c, n, s] = JSON.parse(process.argv[1]); process.stdout.write(String(new RegExp(p).test(c.repeat(n) + s)))'
PY_REDOS = {
    're': 'import re; r = re.search(p, s) is not None',
    'regex': 'import regex; r = regex.search(p, s) is not None',
    'RE2 (google-re2)': 'import re2; r = re2.search(p, s) is not None',
}


def node(*args, stdin=None):
    return subprocess.run([*NODE, *args], input=stdin, capture_output=True, text=True, check=True).stdout


def lines_file(name, cases):
    (out / name).write_text(''.join(f'{label}\t{sample}\n' for label, sample in cases.items()))


def codepoints(s):
    return ' '.join(f'U+{ord(c):04X}' for c in s)


def timed(cmd):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return f'timeout > {TIMEOUT} s'
    if proc.returncode:
        return {'error': proc.stderr.strip().splitlines()[-1][:200]}
    return {'true': 'match', 'True': 'match', 'false': 'no match', 'False': 'no match'}[proc.stdout.strip()]


def redos():
    cases = {label: {'pattern': p, 'input': {'repeat': c, 'count': n, 'suffix': s}} for label, (p, c, n, s) in REDOS.items()}
    (out / 'regex_redos_cases.json').write_text(json.dumps(cases, indent=1) + '\n')
    results = {}
    for label, (p, c, n, s) in REDOS.items():
        row = {}
        for engine, code in PY_REDOS.items():
            row[f'Python {engine}'] = timed([sys.executable, '-c', f'import sys, json; p, c, n, s = json.loads(sys.argv[1]); s = c * n + s; {code}; print(r)',
                                             json.dumps([p, c, n, s])])
        row['Node RegExp (V8 irregexp)'] = timed([*NODE, '-e', NODE_REDOS, json.dumps([p, c, n, s])])
        results[label] = row
        print(label, row)
    return results


def main():
    lines_file('grapheme_clusters.txt', GRAPHEMES)
    lines_file('east_asian_width.txt', WIDTHS)
    lines_file('bidi_isolates.txt', BIDI)
    (out / 'locale_sort_words.txt').write_text('\n'.join(WORDS) + '\n')
    (out / 'tab_widths.txt').write_text('\n'.join(TABS) + '\n')
    (out / 'form_feed_pages.txt').write_text('page 1\n\fpage 2\n\fpage 3\n')
    (out / 'lone_cr_in_lf_text.txt').write_bytes(b'progress 10%\rprogress 100%\nnext line\n')
    (out / 'nul_in_middle.txt').write_bytes(b'before\x00after\n')
    (out / 'overstrike_backspace.txt').write_bytes(b'b\bbo\bol\bld\bd and _\bu_\bn_\bd_\be_\br_\bl_\bi_\bn_\be\n')
    separators = 'vt\x0bff\x0cfs\x1cgs\x1drs\x1enel\x85ls\u2028ps\u2029end\n'
    (out / 'line_separators_c0_c1_unicode.txt').write_text(separators)

    table = [('country', 'language'), ('日本', '日本語'), ('Ｎｏｒｇｅ', 'norsk'), ('한국', '한국어'), ('°±×', 'ambiguous')]
    col = max(wcwidth.wcswidth(a) for a, _ in table) + 2
    (out / 'east_asian_width_table.txt').write_text(''.join(f'{a}{" " * (col - wcwidth.wcswidth(a))}{b}\n' for a, b in table))

    icu = json.loads(node('-e', NODE_JS, stdin=json.dumps({'graphemes': GRAPHEMES, 'locales': LOCALES, 'words': WORDS, 'case': CASE})))
    expected = {
        'versions': {'python unicodedata': unicodedata.unidata_version, 'regex': version('regex'), 'wcwidth': version('wcwidth'),
                     'google-re2': version('google-re2'), **{f'node {k}': v for k, v in icu['versions'].items()}},
        'grapheme_clusters.txt': {label: {'code points': len(s), 'UTF-16 units': len(s.encode('utf-16-le')) // 2, 'UTF-8 bytes': len(s.encode()),
                                          'regex \\X': len(regex.findall(r'\X', s)), 'Intl.Segmenter': icu['graphemes'][label],
                                          'wcwidth.wcswidth': wcwidth.wcswidth(s), 'code point list': codepoints(s)}
                                  for label, s in GRAPHEMES.items()},
        'east_asian_width.txt': {label: {'len': len(s), 'wcwidth.wcswidth': wcwidth.wcswidth(s),
                                         'East_Asian_Width': ''.join(unicodedata.east_asian_width(c) + ' ' for c in s).strip()}
                                 for label, s in WIDTHS.items()},
        'bidi_isolates.txt': {label: [f'U+{ord(c):04X} {unicodedata.name(c)}' for c in s if unicodedata.bidirectional(c) in
                                      ('LRI', 'RLI', 'FSI', 'PDI', 'LRE', 'RLE', 'LRO', 'RLO', 'PDF') or c in '\u200e\u200f']
                              for label, s in BIDI.items()},
        'locale_sort_words.txt': {'Python sorted() (code points)': sorted(WORDS), 'Python sorted(key=str.casefold)': sorted(WORDS, key=str.casefold),
                                  **{f'Intl.Collator {label}': order for label, order in icu['collation'].items()}},
        'case mapping': {s: {'Python upper': s.upper(), 'Python lower': s.lower(), 'Python casefold': s.casefold(), 'Python title': s.title(),
                             **{f'JS {k}': v for k, v in icu['case'][s].items()}} for s in CASE},
        'tab_widths.txt': {repr(s): {f'expandtabs({n})': s.expandtabs(n) for n in (2, 4, 8)} for s in TABS},
        'line_separators_c0_c1_unicode.txt': {'split("\\n")': separators.split('\n'), 'str.splitlines()': separators.splitlines()},
        'lone_cr_in_lf_text.txt': {'split("\\n")': 'progress 10%\rprogress 100%\nnext line\n'.split('\n'),
                                   'str.splitlines()': 'progress 10%\rprogress 100%\nnext line\n'.splitlines(),
                                   'terminal shows': ['progress 100%', 'next line']},
        'nul_in_middle.txt': {'bytes': 13, 'C strlen': 6},
        'overstrike_backspace.txt': {'nroff meaning': '"bold" in bold, "underline" underlined', 'col -b': 'bold and underline'},
        'regex_redos_cases.json': redos(),
    }
    (out / 'expected.json').write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
