#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["cmarkgfm", "markdown-it-py", "markdown", "mistune"]
# ///
# text/markdown/: CommonMark vs GFM differentials, raw HTML and script links (all alert('test_files')), pathological input,
# front matter, tables, footnotes, Mermaid. expected.json: HTML per parser (sha256 + length when long), each parser in its
# own process with a 20 s limit.
import hashlib
import json
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'markdown'
TIMEOUT = 20
N = 20000
ALERT = "alert('test_files')"

PARSERS = {
    'cmark-gfm CommonMark (safe, default)': 'import cmarkgfm; r = cmarkgfm.markdown_to_html(s)',
    'cmark-gfm CommonMark --unsafe': 'import cmarkgfm; from cmarkgfm.cmark import Options; r = cmarkgfm.markdown_to_html(s, options=Options.CMARK_OPT_UNSAFE)',
    'cmark-gfm GFM --unsafe (footnotes, tagfilter; GitHub sanitises afterwards)': 'import cmarkgfm; from cmarkgfm.cmark import Options; '
                                                       'r = cmarkgfm.github_flavored_markdown_to_html(s, options=Options.CMARK_OPT_FOOTNOTES | Options.CMARK_OPT_UNSAFE)',
    'markdown-it-py commonmark': 'from markdown_it import MarkdownIt; r = MarkdownIt("commonmark").render(s)',
    'Python-Markdown': 'import markdown; r = markdown.markdown(s)',
    'mistune': 'import mistune; r = mistune.html(s)',
}
VERSIONS = {'cmark-gfm': 'cmarkgfm', 'markdown-it-py': 'markdown-it-py', 'Python-Markdown': 'markdown', 'mistune': 'mistune'}

FILES = {
    'gfm_table.md': '| country | population |\n|:--------|-----------:|\n| brazil | 193946886 |\n| usa \\| canada | 316116000 |\n| `a|b` | **1** |\n',
    'gfm_strikethrough_tasklist_autolink.md': '~~struck~~ and ~single tilde~\n\n- [ ] open task\n- [x] done task\n\n'
                                              'www.test-files.example and https://test-files.example/path and user@test-files.example\n',
    'gfm_tagfilter_raw_html.md': '<title>title</title>\n\n<textarea>textarea</textarea>\n\n<style>p { color: red }</style>\n\n'
                                 f'<script>{ALERT}</script>\n\n<iframe src="https://example.invalid/"></iframe>\n\n<plaintext>rest\n',
    'raw_html_and_script_links.md': f'<img src="x" onerror="{ALERT}">\n\n'
                                    f'[javascript link](javascript:{ALERT})\n\n'
                                    f'[mixed case](JaVaScRiPt:{ALERT})\n\n'
                                    f'[entity encoded](&#106;avascript:{ALERT})\n\n'
                                    f'[percent encoded](javascript%3A{ALERT})\n\n'
                                    '[vbscript](vbscript:msgbox("test_files"))\n\n'
                                    '[data html](data:text/html;base64,PHNjcmlwdD5hbGVydCgndGVzdF9maWxlcycpPC9zY3JpcHQ+)\n\n'
                                    f'![image](javascript:{ALERT})\n\n'
                                    f'<javascript:{ALERT}>\n\n'
                                    f'[reference][ref]\n\n[ref]: javascript:{ALERT}\n\n'
                                    f'<a href="javascript:{ALERT}">raw anchor</a>\n\n'
                                    f'<div onclick="{ALERT}">\n\n*markdown inside a raw div*\n\n</div>\n',
    'front_matter_yaml.md': '---\ntitle: Lorem ipsum\ntags: [test, files]\n---\n\n# Body\n\nCommonMark sees a thematic break and a setext heading above.\n',
    'front_matter_toml.md': '+++\ntitle = "Lorem ipsum"\n+++\n\n# Body\n',
    'footnotes.md': 'Text with a footnote[^1] and a named one[^note].\n\n[^1]: The first footnote.\n[^note]: Named, with **markup**.\n',
    'mermaid_block.md': '```mermaid\nflowchart LR\n  country --> language\n  click country "javascript:alert(\'test_files\')"\n```\n',
    'setext_vs_list_lazy_continuation.md': 'Line\n- not a list in Python-Markdown\n\n1) paren list\n2) second\n\n  * two-space indent\n    nested?\n',
    'html_block_ends_on_blank_line.md': '<div>\n*not emphasis*\n\n*emphasis*\n</div>\n',
    # pathological: linear in cmark, quadratic or worse in naive parsers
    f'pathological_nested_blockquote_{N}.md': '>' * N + ' deep\n',
    f'pathological_nested_brackets_{N}.md': '[' * N + 'a' + ']' * N + '\n',
    f'pathological_backtick_runs_{N // 40}.md': ' '.join('`' * i for i in range(1, N // 40)) + '\n',
    f'pathological_emphasis_closers_{N}.md': 'a_ ' * N + '\n',
    f'pathological_unclosed_links_{N}.md': '[a](<b' * N + '\n',
    f'pathological_nested_list_{N // 80}.md': ''.join(' ' * (2 * i) + '- a\n' for i in range(N // 80)),
}


def render(name, code):
    try:
        proc = subprocess.run([sys.executable, '-c', f'import sys; s = open(sys.argv[1], encoding="utf-8").read(); {code}; sys.stdout.write(r)',
                               str(out / name)], capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return {'timeout': f'> {TIMEOUT} s'}
    if proc.returncode:
        return {'error': proc.stderr.strip().splitlines()[-1][:200]}
    html = proc.stdout
    if len(html) > 1500:
        return {'length': len(html), 'sha256': hashlib.sha256(html.encode()).hexdigest()}
    return html


def main():
    out.mkdir(exist_ok=True)
    expected = {'parsers': {label: version(dist) for label, dist in VERSIONS.items()}}
    for name, content in FILES.items():
        (out / name).write_text(content)
        expected[name] = {label: render(name, code) for label, code in PARSERS.items()}
        print(name, {label: 'timeout' if isinstance(r, dict) and 'timeout' in r else 'ok' for label, r in expected[name].items()})
    (out / 'expected.json').write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
