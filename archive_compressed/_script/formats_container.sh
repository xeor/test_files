#!/bin/sh
# RAR 5 variants (RAR 7 no longer writes RAR 4), lzip, lzop, ARJ, ZPAQ, zip with Deflate64 and PPMd, squashfs.
# Run: _script/container.sh archive_compressed
set -eu
cd "$(dirname "$0")/.."
base=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp _sourcefiles/lorem1.txt _sourcefiles/lorem2.txt "$tmp/"
cp ../binary/executable/c_hello_world_linux_elf_x86_64 "$tmp/hello"
touch -d '2013-06-24 00:00:00 UTC' "$tmp"/*
cd "$tmp"
c="$base/compressed" a="$base/archive" e="$base/edge_case"
rm -f "$c"/*.rar "$c"/*.part*.rar "$e"/rar_*.rar

echo rar
rar a -idq -m3 -tl "$c/2_files_lorem.rar" lorem1.txt lorem2.txt
rar a -idq -s -tl "$c/2_files_lorem_solid.rar" lorem1.txt lorem2.txt
rar a -idq -pp4ssw0rd -tl "$c/2_files_lorem_p4ssw0rd.rar" lorem1.txt lorem2.txt
rar a -idq -hpp4ssw0rd -tl "$c/2_files_lorem_encrypted_headers_p4ssw0rd.rar" lorem1.txt lorem2.txt
rar a -idq -rr10% -tl "$c/2_files_lorem_recovery_record.rar" lorem1.txt lorem2.txt
rar a -idq -m0 -v2k -tl "$c/hello_elf_multivolume.rar" hello
mkdir -p slip && ln -s ../../../../tmp/rar_symlink_target slip/link && ln -s /etc/passwd slip/abs
touch -h -d "2013-06-24 00:00:00 UTC" slip/link slip/abs slip
rar a -idq -ol -tl "$e/rar_symlink_outside.rar" slip

echo "lzip, lzop, arj, zpaq, 7z"
lzip -9 -c lorem1.txt > "$c/1_file_lorem.txt.lz"
lzop -9 -c lorem1.txt > "$c/1_file_lorem.txt.lzo"
tar --sort=name --mtime=@1372032000 --owner=0 --group=0 --numeric-owner -cf - lorem1.txt lorem2.txt | lzip -9 > "$c/2_files_lorem.tar.lz"
rm -f "$c/2_files_lorem.arj" && arj a -i -y "$c/2_files_lorem.arj" lorem1.txt lorem2.txt > /dev/null
rm -f "$c/2_files_lorem.zpaq" && zpaq add "$c/2_files_lorem.zpaq" lorem1.txt lorem2.txt -method 2 > /dev/null 2>&1
rm -f "$c"/2_files_lorem_method_deflate64.zip "$c"/2_files_lorem_method_ppmd.zip
7z a -bso0 -tzip -mm=Deflate64 "$c/2_files_lorem_method_deflate64.zip" lorem1.txt lorem2.txt
7z a -bso0 -tzip -mm=PPMd "$c/2_files_lorem_method_ppmd.zip" lorem1.txt lorem2.txt
echo squashfs
mkdir sq && cp lorem1.txt lorem2.txt sq/ && touch -d '2013-06-24 00:00:00 UTC' sq sq/*
mksquashfs sq "$a/2_files_lorem.squashfs" -noappend -all-root -mkfs-time 1372032000 -all-time 1372032000 -quiet -no-progress

echo verify
rar lt "$c/2_files_lorem.rar" | grep -E 'Name|Details' | head -4
rar t -idq "$c/hello_elf_multivolume.part1.rar" && echo multivolume ok
7z t "$c/2_files_lorem_method_deflate64.zip" | tail -1
unsquashfs -l "$a/2_files_lorem.squashfs" | tail -2
