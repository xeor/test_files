#!/bin/sh
# Runs in _script/Containerfile: _script/container.sh binary/package
# From ../executable/c_hello_world_linux_elf_x86_64 (static): AppImage (type 2 runtime), snap (mksquashfs as snap pack runs it), Flatpak single-file bundle
# (ostree repo, fixed commit time). From _source/android: classes.dex (d8) as ../bytecode/hello.dex and an Android App Bundle (aapt2 proto
# manifest, bundletool). Everything is built twice to check reproducibility; tool checks in bundles_expected.json.
set -eu
root=$(pwd)
hello=$root/../executable/c_hello_world_linux_elf_x86_64
work=$(mktemp -d)
export SOURCE_DATE_EPOCH=1735689600 HOME="$work/home"
mkdir -p "$HOME"

build() {
    out=$1
    tmp=$(mktemp -d)
    mkdir -p "$out"

    # AppImage
    app=$tmp/AppDir
    mkdir -p "$app/usr/bin"
    cp "$hello" "$app/usr/bin/hello"
    chmod 755 "$app/usr/bin/hello"
    ln -s usr/bin/hello "$app/AppRun"
    printf '[Desktop Entry]\nType=Application\nName=test_files hello\nExec=hello\nIcon=hello\nCategories=Utility;\nTerminal=true\n' > "$app/hello.desktop"
    printf '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64" fill="#2a6"/></svg>\n' > "$app/hello.svg"
    find "$app" -exec touch -h -d @"$SOURCE_DATE_EPOCH" {} +
    ARCH=x86_64 /opt/appimagetool --no-appstream --runtime-file /opt/runtime-x86_64 "$app" "$out/test-files-hello-1.0.0-x86_64.AppImage" > "$tmp/appimage.log" 2>&1 \
        || { cat "$tmp/appimage.log"; exit 1; }

    # snap
    snap=$tmp/snap
    mkdir -p "$snap/meta" "$snap/bin"
    cp "$hello" "$snap/bin/hello"
    chmod 755 "$snap/bin/hello"
    cat > "$snap/meta/snap.yaml" <<'EOF'
name: test-files-hello
version: '1.0.0'
summary: test_files hello world
description: Static hello world from test_files.
architectures: [amd64]
base: core24
confinement: strict
grade: stable
apps:
  hello:
    command: bin/hello
EOF
    find "$snap" -exec touch -h -d @"$SOURCE_DATE_EPOCH" {} +
    # what snap pack runs (snapd snap/squashfs); snap pack itself crashes under amd64 emulation (Go runtime)
    mksquashfs "$snap" "$out/test-files-hello_1.0.0_amd64.snap" -noappend -comp xz -no-fragments -no-progress -all-root -no-xattrs > /dev/null

    # Flatpak bundle
    flat=$tmp/flatpak
    mkdir -p "$flat/files/bin" "$flat/export"
    cp "$hello" "$flat/files/bin/hello"
    chmod 755 "$flat/files/bin/hello"
    printf '[Application]\nname=org.testfiles.Hello\nruntime=org.freedesktop.Platform/x86_64/24.08\nsdk=org.freedesktop.Sdk/x86_64/24.08\ncommand=hello\n' > "$flat/metadata"
    ostree init --repo="$tmp/repo" --mode=archive-z2
    flatpak build-export --disable-sandbox --arch=x86_64 --timestamp=2025-01-01T00:00:00Z --subject='test_files hello' "$tmp/repo" "$flat" stable > /dev/null
    flatpak build-bundle --arch=x86_64 "$tmp/repo" "$out/org.testfiles.Hello.flatpak" org.testfiles.Hello stable

    # DEX and AAB
    android=$tmp/android
    mkdir -p "$android/classes" "$android/dex" "$android/module/base/manifest" "$android/module/base/dex"
    javac --release 11 -cp /opt/platform/android.jar -d "$android/classes" "$root/_source/android/org/testfiles/hello/MainActivity.java"
    d8 --release --min-api 24 --lib /opt/platform/android.jar --output "$android/dex" "$android/classes/org/testfiles/hello/MainActivity.class"
    cp "$android/dex/classes.dex" "$out/hello.dex"
    aapt2 link --proto-format -o "$android/base.apk" -I /opt/platform/android.jar --manifest "$root/_source/android/AndroidManifest.xml" \
        --min-sdk-version 24 --target-sdk-version 37 --version-code 1 --version-name 1.0.0
    python3 - "$android/base.apk" "$android/dex/classes.dex" "$android/base.zip" <<'EOF'
import sys, zipfile
apk, dex, module = sys.argv[1:]
with zipfile.ZipFile(apk) as source, zipfile.ZipFile(module, 'w', zipfile.ZIP_DEFLATED) as target:
    entries = {'manifest/AndroidManifest.xml': source.read('AndroidManifest.xml'), 'resources.pb': source.read('resources.pb'),
               'dex/classes.dex': open(dex, 'rb').read()}
    for name, data in entries.items():
        target.writestr(zipfile.ZipInfo(name, (2025, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
EOF
    java -jar /opt/bundletool.jar build-bundle --modules="$android/base.zip" --output="$out/test-files-hello-1.0.0.aab"
    rm -rf "$tmp"
}

build "$work/a"
build "$work/b"

python3 - "$work" "$root" <<'EOF'
import hashlib, json, os, shutil, subprocess, sys
from pathlib import Path
work, root = Path(sys.argv[1]), Path(sys.argv[2])

def run(*command, **options):
    result = subprocess.run(command, capture_output=True, text=True, **options)
    return {'exit code': result.returncode, 'output': [line for line in (result.stdout + result.stderr).splitlines() if line.strip()][:40]}

digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
names = sorted(path.name for path in (work / 'a').iterdir())
not_reproducible = [name for name in names if digest(work / 'a' / name) != digest(work / 'b' / name)]
targets = {name: root / name for name in names}
targets['hello.dex'] = root.parent / 'bytecode' / 'hello.dex'
for name, target in targets.items():
    shutil.copyfile(work / 'a' / name, target)
    os.chmod(target, 0o755 if name.endswith('.AppImage') else 0o644)
appimage = root / 'test-files-hello-1.0.0-x86_64.AppImage'
runnable = work / 'runnable.AppImage'
runnable.write_bytes(appimage.read_bytes()[:8] + bytes(3) + appimage.read_bytes()[11:])
runnable.chmod(0o755)
extract = work / 'extract'
extract.mkdir()
bundle_repo = work / 'bundle_repo'
subprocess.run(['ostree', 'init', f'--repo={bundle_repo}', '--mode=archive-z2'], check=True)
results = {
    'versions': {'appimagetool': run('/opt/appimagetool', '--version')['output'][-1:], 'mksquashfs': run('mksquashfs', '-version')['output'][:1],
                 'flatpak': run('flatpak', '--version')['output'], 'd8': run('d8', '--version')['output'][:1],
                 'bundletool': run('java', '-jar', '/opt/bundletool.jar', 'version')['output']},
    'not reproducible': not_reproducible,
    'AppImage run (copy with magic zeroed, for binfmt emulation)': run(str(runnable)),
    'AppImage extract': run(str(runnable), '--appimage-extract', cwd=extract),
    'AppImage file': run('file', '-b', str(appimage)),
    'snap listing': run('unsquashfs', '-lls', str(root / 'test-files-hello_1.0.0_amd64.snap')),
    'flatpak import': run('flatpak', 'build-import-bundle', str(bundle_repo), str(root / 'org.testfiles.Hello.flatpak')),
    'flatpak files': run('ostree', f'--repo={bundle_repo}', 'ls', '-R', 'app/org.testfiles.Hello/x86_64/stable'),
    'dexdump': run('dexdump', '-f', str(targets['hello.dex'])),
    'bundletool validate': run('java', '-jar', '/opt/bundletool.jar', 'validate', f'--bundle={root / "test-files-hello-1.0.0.aab"}'),
    'bundletool manifest': run('java', '-jar', '/opt/bundletool.jar', 'dump', 'manifest', f'--bundle={root / "test-files-hello-1.0.0.aab"}'),
}
results['dexdump']['output'] = [line for line in results['dexdump']['output'] if not line.startswith(('Processing', 'Opened'))]
(root / 'bundles_expected.json').write_text(json.dumps(results, indent=1) + '\n')
print(json.dumps(results, indent=1))
EOF
rm -rf "$work"
