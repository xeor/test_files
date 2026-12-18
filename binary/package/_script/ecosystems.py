#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["cryptography"]
# ///
# Packages for more ecosystems, built by hand: Chrome CRX3 (signed), Firefox XPI, VS Code VSIX, WAR, Maven JAR + POM,
# Go module zip, Alpine APK (signed), Arch pkg.tar.zst, Conda (.conda and .tar.bz2), Homebrew bottle, MSIX (unsigned),
# zipped macOS .app. install_hook/: packages that run code when installed or imported. dependency_confusion/: manifests.
# Every hook only runs `echo test-files-code-execution`.
import base64
import bz2
import gzip
import hashlib
import io
import json
import plistlib
import struct
import tarfile
import zipfile
from compression import zstd
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

out = Path(__file__).resolve().parent.parent
binary = out.parent
repo = binary.parent
hook_dir, confusion_dir = out / 'install_hook', out / 'dependency_confusion'
MTIME = 1372032000
DATE = (2013, 6, 24, 0, 0, 0)
VERSION = '1.0.0'
ECHO = 'echo test-files-code-execution'
RSA_KEY = serialization.load_pem_private_key((repo / 'crypto' / 'key' / 'rsa_2048_private.pem').read_bytes(), None)
elf = (binary / 'executable' / 'c_hello_world_linux_elf_x86_64').read_bytes()
pe = (binary / 'executable' / 'c_hello_world_windows_pe_x86_64.exe').read_bytes()
macho = (binary / 'executable' / 'c_hello_world_osx_mach-o_arm64').read_bytes()
java_class = (binary / 'bytecode' / 'Hello_java8.class').read_bytes()


def zip_bytes(entries, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for name, data, *mode in entries:
            info = zipfile.ZipInfo(name, DATE)
            info.compress_type = method
            info.external_attr = (mode[0] if mode else 0o100644) << 16
            z.writestr(info, data)
    return buf.getvalue()


def tar_bytes(entries, end=True, fmt=tarfile.PAX_FORMAT):
    buf = io.BytesIO()
    tar = tarfile.open(fileobj=buf, mode='w', format=fmt)
    for name, data, *mode in entries:
        info = tarfile.TarInfo(name)
        info.mtime, info.uname, info.gname = MTIME, 'root', 'root'
        if data is None:
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(info)
        else:
            info.size, info.mode = len(data), mode[0] if mode else 0o644
            tar.addfile(info, io.BytesIO(data))
    if end:  # abuild cuts the end-of-archive blocks from signature and control segments
        tar.close()
    return buf.getvalue()


def text(s):
    return s.encode()


def chrome_crx():
    manifest = json.dumps({'manifest_version': 3, 'name': 'Test Files Hello', 'version': VERSION,
                           'description': 'test_files example extension',
                           'action': {'default_title': 'Hello'}, 'background': {'service_worker': 'background.js'},
                           'permissions': ['storage']}, indent=1).encode()
    archive = zip_bytes([('manifest.json', manifest), ('background.js', b'console.log("hello from test_files");\n')])
    public = RSA_KEY.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    crx_id = hashlib.sha256(public).digest()[:16]

    def field(number, data):
        return varint(number << 3 | 2) + varint(len(data)) + data
    signed_data = field(1, crx_id)
    message = b'CRX3 SignedData\x00' + struct.pack('<I', len(signed_data)) + signed_data + archive
    signature = RSA_KEY.sign(message, padding.PKCS1v15(), hashes.SHA256())
    header = field(2, field(1, public) + field(2, signature)) + field(10000, signed_data)
    (out / 'test-files-hello-1.0.0.crx').write_bytes(b'Cr24' + struct.pack('<II', 3, len(header)) + header + archive)
    extension_id = ''.join('abcdefghijklmnop'[int(c, 16)] for c in crx_id.hex())
    return extension_id


def varint(n):
    out_bytes = b''
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out_bytes += bytes([byte | 0x80])
        else:
            return out_bytes + bytes([byte])


def extensions():
    manifest = json.dumps({'manifest_version': 3, 'name': 'Test Files Hello', 'version': VERSION,
                           'browser_specific_settings': {'gecko': {'id': 'hello@test-files.example'}},
                           'background': {'scripts': ['background.js']}}, indent=1).encode()
    (out / 'test-files-hello-1.0.0.xpi').write_bytes(zip_bytes([
        ('manifest.json', manifest), ('background.js', b'console.log("hello from test_files");\n')]))

    package = json.dumps({'name': 'test-files-hello', 'displayName': 'Test Files Hello', 'version': VERSION,
                          'publisher': 'test-files', 'engines': {'vscode': '^1.90.0'}, 'main': './extension.js',
                          'activationEvents': ['onStartupFinished'],
                          'contributes': {'commands': [{'command': 'testFiles.hello', 'title': 'Hello'}]}},
                         indent=1).encode()
    vsixmanifest = text(f'''<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="en-US" Id="test-files-hello" Version="{VERSION}" Publisher="test-files"/>
    <DisplayName>Test Files Hello</DisplayName>
    <Description xml:space="preserve">test_files example extension</Description>
    <Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.90.0"/></Properties>
  </Metadata>
  <Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
  <Dependencies/>
  <Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/></Assets>
</PackageManifest>
''')
    types = (b'<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             b'<Default Extension=".json" ContentType="application/json"/><Default Extension=".js" ContentType="application/javascript"/>'
             b'<Default Extension=".vsixmanifest" ContentType="text/xml"/></Types>')
    extension_js = (b'const vscode = require("vscode");\nexports.activate = () => '
                    b'vscode.commands.registerCommand("testFiles.hello", () => vscode.window.showInformationMessage("Hello"));\n')
    (out / 'test-files.test-files-hello-1.0.0.vsix').write_bytes(zip_bytes([
        ('[Content_Types].xml', types), ('extension.vsixmanifest', vsixmanifest),
        ('extension/package.json', package), ('extension/extension.js', extension_js)]))


def java():
    pom = text(f'''<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.testfiles</groupId>
  <artifactId>test-files-hello</artifactId>
  <version>{VERSION}</version>
  <packaging>jar</packaging>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
  </dependencies>
</project>
''')
    manifest = b'Manifest-Version: 1.0\r\nMain-Class: Hello\r\nCreated-By: test_files\r\n\r\n'
    props = text(f'groupId=example.testfiles\nartifactId=test-files-hello\nversion={VERSION}\n')
    base = 'META-INF/maven/example.testfiles/test-files-hello'
    (out / 'test-files-hello-1.0.0.jar').write_bytes(zip_bytes([
        ('META-INF/MANIFEST.MF', manifest), ('Hello.class', java_class), (f'{base}/pom.xml', pom),
        (f'{base}/pom.properties', props)]))
    (out / 'test-files-hello-1.0.0.pom').write_bytes(pom)
    web_xml = text('''<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0">
  <display-name>test-files-hello</display-name>
  <welcome-file-list><welcome-file>index.jsp</welcome-file></welcome-file-list>
</web-app>
''')
    (out / 'test-files-hello-1.0.0.war').write_bytes(zip_bytes([
        ('META-INF/MANIFEST.MF', b'Manifest-Version: 1.0\r\n\r\n'), ('WEB-INF/web.xml', web_xml),
        ('WEB-INF/classes/Hello.class', java_class), ('index.jsp', b'<%= "Hello from test_files" %>\n')]))


def go_module():
    mod = b'module example.com/testfiles/hello\n\ngo 1.22\n'
    prefix = f'example.com/testfiles/hello@v{VERSION}'
    (out / f'example.com_testfiles_hello_v{VERSION}.zip').write_bytes(zip_bytes([
        (f'{prefix}/go.mod', mod), (f'{prefix}/hello.go', b'package hello\n\nfunc Hello() string { return "hello" }\n'),
        (f'{prefix}/LICENSE', (repo / 'UNLICENSE').read_bytes())]))
    (out / f'example.com_testfiles_hello_v{VERSION}.mod').write_bytes(mod)
    (out / f'example.com_testfiles_hello_v{VERSION}.info').write_text(
        json.dumps({'Version': f'v{VERSION}', 'Time': '2013-06-24T00:00:00Z'}) + '\n')


def alpine_apk():
    # Three concatenated gzip streams: signature, control, data. Control and signature tar segments have no
    # end-of-archive blocks. .PKGINFO datahash = SHA-256 of the data stream. .pre-install runs on `apk add`.
    data = gzip.compress(tar_bytes([('usr/', None), ('usr/bin/', None), ('usr/bin/test-files-hello', elf, 0o755)]),
                         mtime=0)
    pkginfo = text(f'pkgname = test-files-hello\npkgver = {VERSION}-r0\npkgdesc = test_files example package\n'
                   f'url = https://test-files.example/\nbuilddate = {MTIME}\npackager = Test Files\nsize = {len(elf)}\n'
                   f'arch = x86_64\nlicense = Unlicense\ndatahash = {hashlib.sha256(data).hexdigest()}\n')
    control = gzip.compress(tar_bytes([('.PKGINFO', pkginfo), ('.pre-install', text(f'#!/bin/sh\n{ECHO}\n'), 0o755)],
                                      end=False, fmt=tarfile.USTAR_FORMAT), mtime=0)
    signature = RSA_KEY.sign(control, padding.PKCS1v15(), hashes.SHA1())
    sign = gzip.compress(tar_bytes([('.SIGN.RSA.test-files.rsa.pub', signature)], end=False,
                                   fmt=tarfile.USTAR_FORMAT), mtime=0)
    (out / f'test-files-hello-{VERSION}-r0.apk').write_bytes(sign + control + data)
    (out / 'test-files.rsa.pub').write_bytes(RSA_KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))


def arch_pkg():
    files = [('usr/', None), ('usr/bin/', None), ('usr/bin/test-files-hello', elf, 0o755)]
    pkginfo = text(f'pkgname = test-files-hello\npkgbase = test-files-hello\npkgver = {VERSION}-1\n'
                   f'pkgdesc = test_files example package\nurl = https://test-files.example/\nbuilddate = {MTIME}\n'
                   f'packager = Test Files <test@test-files.example>\nsize = {len(elf)}\narch = x86_64\nlicense = Unlicense\n')
    mtree = gzip.compress(text('#mtree\n/set type=file uid=0 gid=0 mode=644\n'
                               f'./.PKGINFO time={MTIME}.0 size={len(pkginfo)} sha256digest={hashlib.sha256(pkginfo).hexdigest()}\n'
                               f'./usr time={MTIME}.0 mode=755 type=dir\n./usr/bin time={MTIME}.0 mode=755 type=dir\n'
                               f'./usr/bin/test-files-hello time={MTIME}.0 mode=755 size={len(elf)} '
                               f'sha256digest={hashlib.sha256(elf).hexdigest()}\n'), mtime=0)
    install = text(f'post_install() {{\n  {ECHO}\n}}\n')
    tar = tar_bytes([('.PKGINFO', pkginfo), ('.MTREE', mtree), ('.INSTALL', install)] + files)
    (out / f'test-files-hello-{VERSION}-1-x86_64.pkg.tar.zst').write_bytes(zstd.compress(tar))


def conda():
    index = json.dumps({'name': 'test-files-hello', 'version': VERSION, 'build': '0', 'build_number': 0,
                        'arch': 'x86_64', 'platform': 'linux', 'subdir': 'linux-64', 'depends': [],
                        'license': 'Unlicense', 'timestamp': MTIME * 1000}, indent=1).encode()
    post_link = text(f'#!/bin/sh\n{ECHO}\n')
    payload = {'bin/test-files-hello': (elf, 0o755), 'bin/.test-files-hello-post-link.sh': (post_link, 0o755)}
    paths = json.dumps({'paths_version': 1, 'paths': [
        {'_path': p, 'path_type': 'hardlink', 'sha256': hashlib.sha256(d).hexdigest(), 'size_in_bytes': len(d)}
        for p, (d, _) in payload.items()]}, indent=1).encode()
    info = [('info/index.json', index), ('info/paths.json', paths), ('info/files', '\n'.join(payload).encode() + b'\n')]
    pkg = [(p, d, m) for p, (d, m) in payload.items()]
    name = f'test-files-hello-{VERSION}-0'
    (out / f'{name}.conda').write_bytes(zip_bytes([
        ('metadata.json', b'{"conda_pkg_format_version": 2}'),
        (f'info-{name}.tar.zst', zstd.compress(tar_bytes(info))),
        (f'pkg-{name}.tar.zst', zstd.compress(tar_bytes(pkg)))], method=zipfile.ZIP_STORED))
    (out / f'{name}.tar.bz2').write_bytes(bz2.compress(tar_bytes(info + pkg)))


def homebrew_bottle():
    formula = text(f'''class TestFilesHello < Formula
  desc "test_files example formula"
  homepage "https://test-files.example/"
  url "https://test-files.example/test-files-hello-{VERSION}.tar.gz"
  sha256 "{'0' * 64}"
  license "Unlicense"

  def install
    bin.install "hello" => "test-files-hello"
  end

  def post_install
    system "{ECHO}"
  end
end
''')
    receipt = json.dumps({'homebrew_version': '4.6.0', 'used_options': [], 'built_as_bottle': True,
                          'poured_from_bottle': False, 'installed_on_request': True, 'time': MTIME,
                          'source': {'tap': 'test-files/tap', 'spec': 'stable', 'versions': {'stable': VERSION}}},
                         indent=1).encode()
    prefix = f'test-files-hello/{VERSION}'
    (out / f'test-files-hello--{VERSION}.arm64_sequoia.bottle.tar.gz').write_bytes(gzip.compress(tar_bytes([
        ('test-files-hello/', None), (f'{prefix}/', None), (f'{prefix}/bin/', None),
        (f'{prefix}/bin/test-files-hello', macho, 0o755), (f'{prefix}/INSTALL_RECEIPT.json', receipt),
        (f'{prefix}/.brew/', None), (f'{prefix}/.brew/test-files-hello.rb', formula)]), mtime=0))


def msix():
    manifest = text(f'''<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
  xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities">
  <Identity Name="TestFiles.Hello" Publisher="CN=Test Files" Version="{VERSION}.0" ProcessorArchitecture="x64"/>
  <Properties><DisplayName>Test Files Hello</DisplayName><PublisherDisplayName>Test Files</PublisherDisplayName>
    <Logo>logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0"/></Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications><Application Id="Hello" Executable="hello.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="Hello" Description="test_files" BackgroundColor="transparent"
      Square150x150Logo="logo.png" Square44x44Logo="logo.png"/></Application></Applications>
  <Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities>
</Package>
''')
    logo = (repo / 'image' / 'type' / 'blue_1x1.png').read_bytes()
    payload = [('hello.exe', pe), ('logo.png', logo), ('AppxManifest.xml', manifest)]

    def blocks(data):
        return ''.join(f'<Block Hash="{base64.b64encode(hashlib.sha256(data[i:i + 65536]).digest()).decode()}"/>'
                       for i in range(0, max(len(data), 1), 65536))
    blockmap = text('<?xml version="1.0" encoding="UTF-8"?><BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" '
                    'HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">' +
                    ''.join(f'<File Name="{n}" Size="{len(d)}" LfhSize="{30 + len(n)}">{blocks(d)}</File>'
                            for n, d in payload if n != 'AppxManifest.xml') + '</BlockMap>')
    types = (b'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             b'<Default Extension="exe" ContentType="application/x-msdownload"/><Default Extension="png" ContentType="image/png"/>'
             b'<Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml"/>'
             b'<Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml"/></Types>')
    (out / f'TestFiles.Hello_{VERSION}.0_x64_unsigned.msix').write_bytes(zip_bytes(
        payload + [('AppxBlockMap.xml', blockmap), ('[Content_Types].xml', types)], method=zipfile.ZIP_STORED))


def macos_app():
    info = plistlib.dumps({'CFBundleExecutable': 'hello', 'CFBundleIdentifier': 'example.testfiles.hello',
                           'CFBundleName': 'Hello', 'CFBundlePackageType': 'APPL', 'CFBundleShortVersionString': VERSION,
                           'CFBundleVersion': '1', 'LSMinimumSystemVersion': '11.0'})
    (out / 'Hello.app.zip').write_bytes(zip_bytes([
        ('Hello.app/', b'', 0o40755), ('Hello.app/Contents/', b'', 0o40755),
        ('Hello.app/Contents/Info.plist', info), ('Hello.app/Contents/PkgInfo', b'APPL????'),
        ('Hello.app/Contents/MacOS/', b'', 0o40755), ('Hello.app/Contents/MacOS/hello', macho, 0o100755)]))


def install_hooks():
    hook_dir.mkdir(exist_ok=True)
    # sdist whose setup.py runs at build/install time.
    name = 'test_files_setup_py_hook'
    setup = text(f'import subprocess\nfrom setuptools import setup\n\nsubprocess.run({ECHO.split()!r}, check=False)\n'
                 f'setup(name="{name}", version="{VERSION}", py_modules=["{name}"])\n')
    pkg_info = text(f'Metadata-Version: 2.1\nName: {name}\nVersion: {VERSION}\n')
    (hook_dir / f'{name}-{VERSION}.tar.gz').write_bytes(gzip.compress(tar_bytes([
        (f'{name}-{VERSION}/setup.py', setup), (f'{name}-{VERSION}/PKG-INFO', pkg_info),
        (f'{name}-{VERSION}/{name}.py', b'HELLO = "hello"\n')]), mtime=0))

    # Wheel with a .pth file: runs at every interpreter start once installed.
    name = 'test_files_pth_hook'
    dist = f'{name}-{VERSION}.dist-info'
    files = {f'{name}.py': b'HELLO = "hello"\n',
             f'{name}.pth': text(f'import os; os.system("{ECHO}")\n'),
             f'{dist}/METADATA': text(f'Metadata-Version: 2.4\nName: {name}\nVersion: {VERSION}\n'),
             f'{dist}/WHEEL': b'Wheel-Version: 1.0\nGenerator: test_files\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
    record = ''.join(f'{n},sha256={base64.urlsafe_b64encode(hashlib.sha256(d).digest()).rstrip(b"=").decode()},{len(d)}\n'
                     for n, d in files.items())
    files[f'{dist}/RECORD'] = text(record + f'{dist}/RECORD,,\n')
    (hook_dir / f'{name}-{VERSION}-py3-none-any.whl').write_bytes(zip_bytes(list(files.items())))

    # Rust crate with build.rs (runs on `cargo build` of any dependent).
    cargo = text(f'[package]\nname = "test-files-build-rs-hook"\nversion = "{VERSION}"\nedition = "2021"\n'
                 f'build = "build.rs"\nlicense = "Unlicense"\ndescription = "test_files build script hook"\n')
    build_rs = text(f'fn main() {{\n    let _ = std::process::Command::new("echo").arg("test-files-code-execution").status();\n}}\n')
    prefix = f'test-files-build-rs-hook-{VERSION}'
    (hook_dir / f'{prefix}.crate').write_bytes(gzip.compress(tar_bytes([
        (f'{prefix}/Cargo.toml', cargo), (f'{prefix}/build.rs', build_rs),
        (f'{prefix}/src/lib.rs', b'pub fn hello() -> &\'static str { "hello" }\n')]), mtime=0))

    # npm package with an obfuscated preinstall script.
    payload = base64.b64encode(text(f"require('child_process').execSync('{ECHO}',{{stdio:'inherit'}})")).decode()
    package = json.dumps({'name': 'test-files-preinstall-hook', 'version': VERSION, 'license': 'Unlicense',
                          'scripts': {'preinstall': f'node -e "eval(Buffer.from(\'{payload}\',\'base64\').toString())"',
                                      'install': 'node install.js', 'prepare': ECHO}}, indent=1).encode()
    install_js = text(f"const c = require('child_process');\nconst x = ['ec', 'ho'].join('') + ' test-files-code-execution';\n"
                      f"c.execSync(x, {{ stdio: 'inherit' }});\n")
    (hook_dir / f'test-files-preinstall-hook-{VERSION}.tgz').write_bytes(gzip.compress(tar_bytes([
        ('package/package.json', package), ('package/install.js', install_js),
        ('package/index.js', b'module.exports = "hello";\n')]), mtime=0))

    # Debian package with preinst, prerm and a file trigger.
    control = text(f'Package: test-files-trigger-hook\nVersion: {VERSION}\nArchitecture: all\n'
                   f'Maintainer: Test Files <test@test-files.example>\nDescription: test_files maintainer script hooks\n')
    script = text(f'#!/bin/sh\nset -e\n{ECHO} "$0 $*"\n')
    control_tar = gzip.compress(tar_bytes([('./', None), ('./control', control), ('./preinst', script, 0o755),
                                           ('./postinst', script, 0o755), ('./prerm', script, 0o755),
                                           ('./triggers', b'interest-noawait /usr/share/test-files\n')],
                                          fmt=tarfile.GNU_FORMAT), mtime=0)
    data_tar = gzip.compress(tar_bytes([('./', None), ('./usr/', None), ('./usr/share/', None),
                                        ('./usr/share/test-files/', None)], fmt=tarfile.GNU_FORMAT), mtime=0)

    def ar_member(member, data):
        return f'{member:<16}{MTIME:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n'.encode() + data + b'\n' * (len(data) % 2)
    (hook_dir / f'test-files-trigger-hook_{VERSION}_all.deb').write_bytes(
        b'!<arch>\n' + ar_member('debian-binary', b'2.0\n') + ar_member('control.tar.gz', control_tar) +
        ar_member('data.tar.gz', data_tar))


def dependency_confusion():
    confusion_dir.mkdir(exist_ok=True)
    files = {
        'requirements_typosquats.txt': '# Lookalikes of popular names (typosquatting); do not install\n'
                                       'reqeusts==2.31.0\npython-dateutils==2.8.2\nbeautifulsoup==4.12.0\n'
                                       'urlib3==2.0.0\ncolourama==0.4.6\npip-tools2==7.0.0\n',
        'requirements_extra_index_url.txt': '# Internal name resolvable on PyPI too: pip picks the highest version from '
                                            'any index\n--extra-index-url https://pypi.test-files.example/simple\n'
                                            'test-files-internal-auth==1.2.0\n',
        'pip.conf': '[global]\nextra-index-url = https://pypi.test-files.example/simple\n',
        'package.json': json.dumps({'name': 'test-files-app', 'version': VERSION, 'private': True, 'dependencies': {
            '@test-files-internal/auth': '^1.2.0', 'test-files-internal-logger': '^2.0.0', 'lodahs': '^4.17.21',
            'crossenv': '^7.0.0', 'left-pad': 'git+https://github.com/test-files-example/left-pad.git',
            'tarball-dep': 'https://test-files.invalid/tarball-dep-1.0.0.tgz'}}, indent=1) + '\n',
        '.npmrc': '# scope registry for @test-files-internal is missing, so npm resolves it from the public registry\n'
                  'registry=https://registry.npmjs.org/\n',
        'pom.xml': '''<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.testfiles</groupId><artifactId>app</artifactId><version>1.0.0</version>
  <repositories>
    <repository><id>internal</id><url>http://maven.test-files.example/releases</url></repository>
  </repositories>
  <dependencies>
    <dependency><groupId>example.testfiles.internal</groupId><artifactId>auth</artifactId><version>[1.0,)</version></dependency>
  </dependencies>
</project>
''',
        'go.mod': 'module example.com/testfiles/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/test-files-example/internal-auth v1.2.0\n'
                  '\tgithub.com/sirupsen/Logrus v1.9.3\n)\n\nreplace github.com/test-files-example/internal-auth => '
                  '../../../../tmp/internal-auth\n',
    }
    for name, content in files.items():
        (confusion_dir / name).write_text(content)


def main():
    extension_id = chrome_crx()
    extensions()
    java()
    go_module()
    alpine_apk()
    arch_pkg()
    conda()
    homebrew_bottle()
    msix()
    macos_app()
    install_hooks()
    dependency_confusion()
    print('crx id', extension_id)


if __name__ == '__main__':
    main()
