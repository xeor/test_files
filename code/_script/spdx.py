#!/usr/bin/env python3
# SPDX license headers (stdlib; license texts from spdx/license-list-data):
#   spdx/reuse_project/  REUSE 3.3 compliant: per-file headers, OR and WITH expressions, LicenseRef, .license sidecar,
#                        REUSE.toml annotation, snippet tags          check: reuse --root code/spdx/reuse_project lint
#   spdx/invalid/        unknown, deprecated and malformed identifiers, WITH on a license, two identifiers, no copyright
import urllib.request
from pathlib import Path

LICENSE_LIST = 'https://raw.githubusercontent.com/spdx/license-list-data/v3.29.0/text/{}.txt'
spdx = Path(__file__).resolve().parent.parent / 'spdx'
project, invalid = spdx / 'reuse_project', spdx / 'invalid'
COPYRIGHT = 'SPDX-FileCopyrightText: 2013 Test Files <dev@test-files.example>'


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


for name in ('MIT', 'Apache-2.0', 'LLVM-exception'):
    target = project / 'LICENSES' / f'{name}.txt'
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        with urllib.request.urlopen(LICENSE_LIST.format(name), timeout=30) as response:
            target.write_bytes(response.read())
write(project / 'LICENSES' / 'LicenseRef-TestFiles-Proprietary.txt',
      'Test Files proprietary license (fictional).\n\nAll rights reserved. Test data only: no rights are granted.\n')

# The headers are split so this generator itself does not carry SPDX tags
TAG = 'SPDX-' + 'License-Identifier'
write(project / 'src' / 'main.py', f'# {COPYRIGHT}\n#\n# {TAG}: MIT\n\nprint("Hello, world")\n')
write(project / 'src' / 'lib.rs', f'// {COPYRIGHT}\n// {TAG}: Apache-2.0 OR MIT\n\npub fn greet() -> &\'static str {{\n    "Hello, world"\n}}\n')
write(project / 'src' / 'runtime.c', f'/*\n * {COPYRIGHT}\n * {TAG}: Apache-2.0 WITH LLVM-exception\n */\n\nint answer(void) {{ return 42; }}\n')
write(project / 'src' / 'licensing.js', f'// {COPYRIGHT}\n// {TAG}: LicenseRef-TestFiles-Proprietary\n\nexport const tier = "enterprise";\n')
write(project / 'src' / 'vendored.py', f'''# {COPYRIGHT}
# {TAG}: MIT


def own_code():
    return 1


# SPDX-SnippetBegin
# SPDX-SnippetCopyrightText: 2010 Upstream Project <upstream@test-files.example>
# {TAG}: Apache-2.0
def vendored_code():
    return 2
# SPDX-SnippetEnd
''')
(project / 'assets').mkdir(parents=True, exist_ok=True)
(project / 'assets' / 'logo.png').write_bytes(bytes.fromhex(
    '89504e470d0a1a0a0000000d4948445200000001000000010806000000'
    '1f15c4890000000d49444154789c63f8cfc0f01f0005000201a1f9f1a20000000049454e44ae426082'))
write(project / 'assets' / 'logo.png.license', f'{COPYRIGHT}\n{TAG}: MIT\n')
write(project / 'data' / 'countries.csv', 'country,capital\nnorway,Oslo\n')
write(project / 'REUSE.toml', f'''version = 1

[[annotations]]
path = "data/**"
precedence = "aggregate"
SPDX-FileCopyrightText = "2013 Test Files <dev@test-files.example>"
{TAG} = "MIT"

[[annotations]]
path = "REUSE.toml"
SPDX-FileCopyrightText = "2013 Test Files <dev@test-files.example>"
{TAG} = "MIT"
''')

write(invalid / 'unknown_identifier.py', f'# {COPYRIGHT}\n# {TAG}: MIT-ish\n')
write(invalid / 'deprecated_identifier.c', f'// {COPYRIGHT}\n// {TAG}: GPL-2.0+\n')
write(invalid / 'malformed_expression.js', f'// {COPYRIGHT}\n// {TAG}: MIT AND OR Apache-2.0\n')
write(invalid / 'unbalanced_parentheses.rs', f'// {COPYRIGHT}\n// {TAG}: (MIT OR Apache-2.0\n')
write(invalid / 'with_license_not_exception.go', f'// {COPYRIGHT}\n// {TAG}: MIT WITH Apache-2.0\n')
write(invalid / 'two_identifiers.py', f'# {COPYRIGHT}\n# {TAG}: MIT\n# {TAG}: GPL-3.0-only\n')
write(invalid / 'missing_copyright.py', f'# {TAG}: MIT\n')
write(invalid / 'missing_license.py', f'# {COPYRIGHT}\n')
