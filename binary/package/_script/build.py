#!/usr/bin/env python3
# Minimal packages built by hand (no build tools needed): Python wheel and sdist, Debian .deb, npm tarball
import base64
import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

out = Path(__file__).resolve().parent.parent
binary = out.parent
MTIME = 1372032000
DATE = (2013, 6, 24, 0, 0, 0)
NAME, VERSION = 'test_files_hello', '1.0.0'
module = b'def hello():\n    return "Hello from a wheel"\n'


def tar_bytes(entries, compress=True):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.GNU_FORMAT) as archive:
        for name, data, mode in entries:
            info = tarfile.TarInfo(name)
            info.mtime, info.uid, info.gid, info.uname, info.gname = MTIME, 0, 0, 'root', 'root'
            if data is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(info)
            else:
                info.size, info.mode = len(data), mode
                archive.addfile(info, io.BytesIO(data))
    raw = buffer.getvalue()
    return gzip.compress(raw, mtime=0) if compress else raw


# Wheel (PEP 427)
dist_info = f'{NAME}-{VERSION}.dist-info'
files = {
    f'{NAME}/__init__.py': module,
    f'{dist_info}/METADATA': f'Metadata-Version: 2.4\nName: {NAME}\nVersion: {VERSION}\nSummary: test_files example wheel\nLicense-Expression: Unlicense\n'.encode(),
    f'{dist_info}/WHEEL': b'Wheel-Version: 1.0\nGenerator: test_files\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    f'{dist_info}/top_level.txt': f'{NAME}\n'.encode(),
}
record = ''
for name, data in files.items():
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
    record += f'{name},sha256={digest},{len(data)}\n'
files[f'{dist_info}/RECORD'] = (record + f'{dist_info}/RECORD,,\n').encode()
with zipfile.ZipFile(out / f'{NAME}-{VERSION}-py3-none-any.whl', 'w') as wheel:
    for name, data in files.items():
        wheel.writestr(zipfile.ZipInfo(name, DATE), data, zipfile.ZIP_DEFLATED)

# sdist (PEP 625)
prefix = f'{NAME}-{VERSION}'
pyproject = f'[project]\nname = "{NAME}"\nversion = "{VERSION}"\n\n[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n'.encode()
(out / f'{prefix}.tar.gz').write_bytes(tar_bytes([
    (f'{prefix}/pyproject.toml', pyproject, 0o644),
    (f'{prefix}/{NAME}/__init__.py', module, 0o644),
    (f'{prefix}/PKG-INFO', files[f'{dist_info}/METADATA'], 0o644),
]))

# Debian package: ar archive of debian-binary, control.tar.gz, data.tar.gz
executable = (binary / 'executable' / 'c_hello_world_linux_elf_x86_64').read_bytes()
control = (
    f'Package: test-files-hello\nVersion: {VERSION}\nArchitecture: amd64\nMaintainer: Test Files <test@test-files.example>\n'
    f'Installed-Size: {len(executable) // 1024 + 1}\nSection: misc\nPriority: optional\nDescription: test_files example package\n Prints hello world.\n'
).encode()
postinst = b'#!/bin/sh\nset -e\necho "test_files postinst ran"\n'
control_tar = tar_bytes([('./', None, 0), ('./control', control, 0o644), ('./postinst', postinst, 0o755)])
data_tar = tar_bytes([
    ('./', None, 0), ('./usr/', None, 0), ('./usr/bin/', None, 0),
    ('./usr/bin/test-files-hello', executable, 0o755),
])


def ar_member(name, data):
    header = f'{name:<16}{MTIME:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n'.encode()
    return header + data + b'\n' * (len(data) % 2)


(out / f'test-files-hello_{VERSION}_amd64.deb').write_bytes(
    b'!<arch>\n' + ar_member('debian-binary', b'2.0\n') + ar_member('control.tar.gz', control_tar) + ar_member('data.tar.gz', data_tar)
)

# npm tarball (as npm pack makes it: package/ prefix)
package_json = json.dumps({
    'name': 'test-files-hello', 'version': VERSION, 'description': 'test_files example npm package', 'license': 'Unlicense',
    'main': 'index.js', 'scripts': {'postinstall': 'node -e "console.log(\'test_files postinstall ran\')"'},
}, indent=2).encode() + b'\n'
(out / f'test-files-hello-{VERSION}.tgz').write_bytes(tar_bytes([
    ('package/package.json', package_json, 0o644),
    ('package/index.js', b"module.exports = () => 'Hello from an npm package';\n", 0o644),
]))
