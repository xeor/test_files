#!/usr/bin/env python3
# More packages: RubyGem (gem build), Rust crate (cargo package), NuGet, RPM (built by hand, %post script), unsigned iOS IPA.
import gzip
import os
import hashlib
import plistlib
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

out = Path(__file__).resolve().parent.parent
binary = out.parent
VERSION = '1.0.0'
MTIME = 1372032000
DATE = (2013, 6, 24, 0, 0, 0)
SOURCE_DATE = {'SOURCE_DATE_EPOCH': str(MTIME)}


def run(*command, cwd, env=None):
    subprocess.run(command, cwd=cwd, check=True, capture_output=True, env={**os.environ, **(env or {})})


# RubyGem
with tempfile.TemporaryDirectory() as tmp:
    Path(tmp, 'lib').mkdir()
    Path(tmp, 'lib', 'test_files_hello.rb').write_text("module TestFilesHello\n  def self.hello\n    'Hello from a gem'\n  end\nend\n")
    Path(tmp, 'test-files-hello.gemspec').write_text(f'''Gem::Specification.new do |s|
  s.name = 'test-files-hello'
  s.version = '{VERSION}'
  s.summary = 'test_files example gem'
  s.authors = ['Test Files']
  s.email = 'test@test-files.example'
  s.license = 'Unlicense'
  s.files = ['lib/test_files_hello.rb']
  s.homepage = 'https://test-files.example/'
end
''')
    run('gem', 'build', 'test-files-hello.gemspec', cwd=tmp, env=SOURCE_DATE)
    shutil.copy(Path(tmp, f'test-files-hello-{VERSION}.gem'), out)

# Rust crate (.crate is what cargo publish uploads)
with tempfile.TemporaryDirectory() as tmp:
    Path(tmp, 'src').mkdir()
    Path(tmp, 'Cargo.toml').write_text(f'[package]\nname = "test-files-hello"\nversion = "{VERSION}"\nedition = "2021"\n'
                                       'description = "test_files example crate"\nlicense = "Unlicense"\n')
    Path(tmp, 'src', 'lib.rs').write_text('pub fn hello() -> &\'static str {\n    "Hello from a crate"\n}\n')
    run('cargo', 'package', '--offline', '--no-verify', '--allow-dirty', '--quiet', cwd=tmp, env={**SOURCE_DATE, 'CARGO_TARGET_DIR': str(Path(tmp, 'target'))})
    shutil.copy(Path(tmp, 'target', 'package', f'test-files-hello-{VERSION}.crate'), out)


def zip_write(path, entries):
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(zipfile.ZipInfo(name, DATE), data, zipfile.ZIP_DEFLATED)


# NuGet package (OPC zip with .nuspec)
nuspec = f'''<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>TestFiles.Hello</id>
    <version>{VERSION}</version>
    <authors>Test Files</authors>
    <description>test_files example NuGet package</description>
    <license type="expression">Unlicense</license>
  </metadata>
</package>
'''
zip_write(out / f'TestFiles.Hello.{VERSION}.nupkg', [
    ('TestFiles.Hello.nuspec', nuspec),
    ('content/hello.txt', 'Hello from a NuGet package\n'),
    ('[Content_Types].xml', '<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
     '<Default Extension="nuspec" ContentType="application/octet"/><Default Extension="txt" ContentType="application/octet"/>'
     '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/></Types>'),
    ('_rels/.rels', '<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
     '<Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="/TestFiles.Hello.nuspec" Id="R1"/></Relationships>'),
])

# Unsigned iOS app archive: Payload/<App>.app with Info.plist and an arm64 Mach-O (macOS binary, will not run on iOS)
info = plistlib.dumps({'CFBundleIdentifier': 'example.test-files.hello', 'CFBundleName': 'TestFilesHello',
                       'CFBundleExecutable': 'TestFilesHello', 'CFBundleVersion': '1', 'CFBundleShortVersionString': VERSION,
                       'CFBundlePackageType': 'APPL', 'MinimumOSVersion': '15.0', 'CFBundleSupportedPlatforms': ['iPhoneOS']},
                      fmt=plistlib.FMT_BINARY)
zip_write(out / f'TestFilesHello-{VERSION}-unsigned.ipa', [
    ('Payload/TestFilesHello.app/Info.plist', info),
    ('Payload/TestFilesHello.app/TestFilesHello', (binary / 'executable' / 'c_hello_world_osx_mach-o_arm64').read_bytes()),
])

# RPM v4 (noarch): lead, signature header, header, gzip cpio payload; %post echoes
RPM_INT16, RPM_INT32, RPM_STRING, RPM_BIN, RPM_STRING_ARRAY, RPM_I18NSTRING = 3, 4, 6, 7, 8, 9


def rpm_header(entries, region_tag):
    """entries: [(tag, type, value)]; region_tag 62 (signature) or 63 (immutable)."""
    store, index = bytearray(), []
    for tag, kind, value in sorted(entries):
        if kind == RPM_INT16:
            store += b'\0' * (-len(store) % 2)
            data, count = b''.join(struct.pack('>H', v) for v in value), len(value)
        elif kind == RPM_INT32:
            store += b'\0' * (-len(store) % 4)
            data, count = b''.join(struct.pack('>I', v) for v in value), len(value)
        elif kind in (RPM_STRING, RPM_I18NSTRING):
            data, count = value.encode() + b'\0', 1
        elif kind == RPM_STRING_ARRAY:
            data, count = b''.join(v.encode() + b'\0' for v in value), len(value)
        else:
            data, count = value, len(value)
        index.append((tag, kind, len(store), count))
        store += data
    count = len(index) + 1
    trailer = struct.pack('>iiii', region_tag, RPM_BIN, -count * 16, 16)
    region = struct.pack('>IIII', region_tag, RPM_BIN, len(store), 16)
    store += trailer
    body = region + b''.join(struct.pack('>IIII', *e) for e in index)
    return b'\x8e\xad\xe8\x01\0\0\0\0' + struct.pack('>II', count, len(store)) + body + bytes(store)


def cpio_newc(entries):
    out_bytes = bytearray()
    for number, (name, data, mode) in enumerate(entries + [('TRAILER!!!', b'', 0)], 1):
        name_bytes = name.encode() + b'\0'
        fields = [number if mode else 0, mode, 0, 0, 1, MTIME if mode else 0, len(data), 0, 0, 0, 0, len(name_bytes), 0]
        out_bytes += b'070701' + ''.join(f'{f:08X}' for f in fields).encode() + name_bytes
        out_bytes += b'\0' * (-len(out_bytes) % 4) + data + b'\0' * (-len(data) % 4)
    return bytes(out_bytes)


content = b'Hello from an RPM package\n'
path_dir, path_base = '/usr/share/test-files-hello/', 'hello.txt'
payload = gzip.compress(cpio_newc([('.' + path_dir + path_base, content, 0o100644)]), mtime=0)
header = rpm_header([
    (1000, RPM_STRING, 'test-files-hello'), (1001, RPM_STRING, VERSION), (1002, RPM_STRING, '1'),
    (1004, RPM_I18NSTRING, 'test_files example RPM'), (1005, RPM_I18NSTRING, 'Installs one text file; %post echoes.'),
    (1006, RPM_INT32, [MTIME]), (1007, RPM_STRING, 'test-files.example'), (1009, RPM_INT32, [len(content)]),
    (1014, RPM_STRING, 'Unlicense'), (1016, RPM_I18NSTRING, 'Unspecified'), (1021, RPM_STRING, 'linux'), (1022, RPM_STRING, 'noarch'),
    (1024, RPM_STRING, 'echo "test_files %post ran"'), (1086, RPM_STRING, '/bin/sh'),
    (1028, RPM_INT32, [len(content)]), (1030, RPM_INT16, [0o100644]), (1033, RPM_INT16, [0]), (1034, RPM_INT32, [MTIME]),
    (1035, RPM_STRING_ARRAY, [hashlib.sha256(content).hexdigest()]), (1036, RPM_STRING_ARRAY, ['']), (1037, RPM_INT32, [0]),
    (1039, RPM_STRING_ARRAY, ['root']), (1040, RPM_STRING_ARRAY, ['root']), (1044, RPM_STRING, f'test-files-hello-{VERSION}-1.src.rpm'),
    (1047, RPM_STRING_ARRAY, ['test-files-hello']), (1112, RPM_INT32, [8]), (1113, RPM_STRING_ARRAY, [f'{VERSION}-1']),
    (1064, RPM_STRING, '4.18.0'), (1095, RPM_INT32, [1]), (1096, RPM_INT32, [1]), (1097, RPM_STRING_ARRAY, ['']),
    (1116, RPM_INT32, [0]), (1117, RPM_STRING_ARRAY, [path_base]), (1118, RPM_STRING_ARRAY, [path_dir]),
    (1124, RPM_STRING, 'cpio'), (1125, RPM_STRING, 'gzip'), (1126, RPM_STRING, '9'), (5011, RPM_INT32, [8]),
], 63)
signature = rpm_header([
    (1000, RPM_INT32, [len(header) + len(payload)]), (1004, RPM_BIN, hashlib.md5(header + payload).digest()),
    (273, RPM_STRING, hashlib.sha256(header).hexdigest()), (1007, RPM_INT32, [len(gzip.decompress(payload))]),
], 62)
signature += b'\0' * (-len(signature) % 8)
lead = b'\xed\xab\xee\xdb' + struct.pack('>BBhh', 3, 0, 0, 0) + f'test-files-hello-{VERSION}-1'.encode().ljust(66, b'\0')
lead += struct.pack('>hh', 1, 5) + b'\0' * 16
(out / f'test-files-hello-{VERSION}-1.noarch.rpm').write_bytes(lead + signature + header + payload)
