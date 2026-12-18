#!/bin/sh
# Unsigned macOS flat package (xar) with the arm64 hello world and a postinstall that only echoes (macOS host).
# pkgbuild stores xattrs (com.apple.provenance) as AppleDouble ._ files: drop them from Payload, Bom and Scripts.
set -eu
cd "$(dirname "$0")/.."
out=test-files-hello-1.0.0.pkg
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/root/usr/local/bin" "$tmp/scripts"
cp ../executable/c_hello_world_osx_mach-o_arm64 "$tmp/root/usr/local/bin/test-files-hello"
chmod 755 "$tmp/root/usr/local/bin/test-files-hello"
printf '#!/bin/sh\necho test-files-code-execution\nexit 0\n' > "$tmp/scripts/postinstall"
chmod 755 "$tmp/scripts/postinstall"
find "$tmp" -exec touch -h -t 201306240000 {} +
pkgbuild --quiet --root "$tmp/root" --scripts "$tmp/scripts" --identifier example.testfiles.hello --version 1.0.0 \
  --install-location / "$tmp/raw.pkg"

pkgutil --expand "$tmp/raw.pkg" "$tmp/x"
rm -f "$tmp"/x/Scripts/._*
python3 - "$tmp/x" <<'PY'
import gzip
import sys
from pathlib import Path

x = Path(sys.argv[1])
data, out, pos = gzip.decompress((x / 'Payload').read_bytes()), b'', 0
while True:  # cpio odc: 76-byte header, name, body
    namesize, filesize = int(data[pos + 59:pos + 65], 8), int(data[pos + 65:pos + 76], 8)
    name = data[pos + 76:pos + 76 + namesize - 1].decode()
    end = pos + 76 + namesize + filesize
    if not name.rsplit('/', 1)[-1].startswith('._'):
        out += data[pos:end]
    if name == 'TRAILER!!!':
        break
    pos = end
(x / 'Payload').write_bytes(gzip.compress(out, mtime=0))
info = x / 'PackageInfo'
info.write_text(info.read_text().replace('numberOfFiles="9"', 'numberOfFiles="5"'))
PY
lsbom "$tmp/x/Bom" | grep -v '/\._' > "$tmp/bom.txt"
mkbom -i "$tmp/bom.txt" "$tmp/x/Bom"
pkgutil --flatten "$tmp/x" "$tmp/flat.pkg"
mkdir "$tmp/flat"
(cd "$tmp/flat" && xar -xf ../flat.pkg)
rm -f "$out"
(cd "$tmp/flat" && xar -c --distribution --prop-exclude ea --compression gzip --no-compress '^Payload$' \
  -f "$OLDPWD/$out" Bom Payload Scripts PackageInfo)
