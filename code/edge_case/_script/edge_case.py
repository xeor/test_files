#!/usr/bin/env python3
import subprocess
from pathlib import Path

out = Path(__file__).resolve().parent.parent
RLO, LRI, PDI = chr(0x202E), chr(0x2066), chr(0x2069)
CYRILLIC_I = chr(0x0456)
HANGUL_FILLER = chr(0x3164)


def write(name, text, encoding='utf-8', newline='\n'):
    (out / name).write_bytes(text.replace('\n', newline).encode(encoding))


# Trojan Source (CVE-2021-42574), examples from trojansource.codes.
# Displays as a commented-out admin check; actually always prints.
write(
    'trojan_source_commenting_out.js',
    '#!/usr/bin/env node\n'
    'var isAdmin = false;\n'
    f'/*{RLO} }} {LRI}if (isAdmin){PDI} {LRI} begin admins only */\n'
    '    console.log("You are an admin.");\n'
    f'/* end admins only {RLO} {{{LRI}*/\n',
)
# Displays as comparing to "user"; the string actually contains the "comment".
write(
    'trojan_source_stretched_string.py',
    '#!/usr/bin/env python3\n'
    'access_level = "user"\n'
    f'if access_level != "user{RLO} {LRI}# Check if admin{PDI} {LRI}":\n'
    '    print("You are an admin.")\n',
)
# Cyrillic i in the second name: looks identical
write(
    'homoglyph_identifier.py',
    'def is_admin():\n    return False\n\n\n'
    f'def {CYRILLIC_I}s_admin():\n    return True\n\n\n'
    f'if {CYRILLIC_I}s_admin():\n    print("You are an admin.")\n',
)
# Hangul filler is a valid, invisible JS identifier
write(
    'invisible_identifier.js',
    f"const {{ timeout, {HANGUL_FILLER} }} = {{ timeout: 5, {HANGUL_FILLER}: 'echo injected' }};\n"
    f"const commands = ['ls', {HANGUL_FILLER}];\n"
    'console.log(commands);\n',
)
write('bom_utf8.py', 'print("file starts with a UTF-8 BOM")\n', encoding='utf-8-sig')
write('crlf_line_endings.py', 'print("CRLF line endings")\nprint("second line")\n', newline='\r\n')
write('mixed_tabs_spaces_taberror.py', 'if True:\n    print("spaces")\n\tprint("tab")\n')
write('script_without_shebang', 'echo "no shebang: which interpreter runs this?"\n')
# Valid sh and valid Python: sh runs exec, Python sees a string literal
write(
    'polyglot_sh_python.py',
    '#!/bin/sh\n'
    "''''exec python3 \"$0\" \"$@\" # '''\n"
    'print("running as Python")\n',
)

# Minified JS with source map, from code/countryinfo/javascript

subprocess.run(
    ['npx', '--yes', 'esbuild@0.25', str(out.parent / 'countryinfo' / 'javascript' / 'countryinfo.mjs'), '--minify', '--sourcemap',
     '--platform=node', '--format=esm', f'--outfile={out / "countryinfo.min.mjs"}', '--log-level=warning'],
    check=True,
)
(out / 'countryinfo.min.mjs').chmod(0o644)
