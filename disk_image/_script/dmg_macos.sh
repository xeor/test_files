#!/bin/sh
# DMG images with lorem1.txt and dir/lorem2.txt. macOS only (hdiutil), outside the agent sandbox:
#   sh disk_image/_script/dmg_macos.sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/src/dir"
cp ../archive_compressed/_sourcefiles/lorem1.txt "$tmp/src/"
cp ../archive_compressed/_sourcefiles/lorem2.txt "$tmp/src/dir/"
touch -t 201306240000 "$tmp/src" "$tmp/src/dir" "$tmp/src/lorem1.txt" "$tmp/src/dir/lorem2.txt"
make() { rm -f "$1"; shift; hdiutil create -quiet -volname TESTFILES -srcfolder "$tmp/src" "$@"; }
make hfsplus_udzo.dmg -fs HFS+ -format UDZO hfsplus_udzo.dmg
make apfs_ulfo.dmg -fs APFS -format ULFO apfs_ulfo.dmg
make apfs_udro_uncompressed.dmg -fs APFS -format UDRO apfs_udro_uncompressed.dmg
rm -f apfs_aes256_p4ssw0rd.dmg
printf p4ssw0rd | hdiutil create -quiet -volname TESTFILES -srcfolder "$tmp/src" -fs APFS -format UDZO \
  -encryption AES-256 -stdinpass apfs_aes256_p4ssw0rd.dmg
for f in hfsplus_udzo.dmg apfs_ulfo.dmg apfs_udro_uncompressed.dmg; do hdiutil verify -quiet "$f" && echo "$f ok"; done
