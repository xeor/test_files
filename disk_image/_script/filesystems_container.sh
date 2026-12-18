#!/bin/sh
# ext4, btrfs (keeps the container SELinux xattr), erofs, NTFS with lorem1.txt and dir/lorem2.txt; empty exFAT (no userspace copy tool); EWF (E01) of the GPT disk; LUKS1/LUKS2 (p4ssw0rd, cheap KDF) holding fat12_128KiB.img.
# Run: _script/container.sh disk_image
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export SOURCE_DATE_EPOCH=1372032000 E2FSPROGS_FAKE_TIME=1372032000
src="$tmp/src"
mkdir -p "$src/dir"
cp ../archive_compressed/_sourcefiles/lorem1.txt "$src/"
cp ../archive_compressed/_sourcefiles/lorem2.txt "$src/dir/"
find "$src" -exec touch -h -d @1372032000 {} +
uuid=13062400-0000-4000-8000-746573746669

echo ext4 btrfs erofs ntfs exfat
rm -f ext4_4MiB.img && truncate -s 4M ext4_4MiB.img
mke2fs -q -t ext4 -b 1024 -L TESTFILES -U "$uuid" -E hash_seed="$uuid",root_owner=0:0 -d "$src" ext4_4MiB.img
# -d copies the SELinux label the container gives every file; drop it so the image does not depend on the host
for path in / /lorem1.txt /dir /dir/lorem2.txt; do debugfs -w -R "ea_rm $path security.selinux" ext4_4MiB.img 2>/dev/null; done
rm -f btrfs.img && truncate -s 128M btrfs.img
mkfs.btrfs -q --mixed -L TESTFILES -U "$uuid" --rootdir "$src" --shrink btrfs.img
rm -f erofs.img && mkfs.erofs --quiet -x -1 -L TESTFILES -U "$uuid" -T 1372032000 --all-root erofs.img "$src"
rm -f ntfs_2MiB.img && truncate -s 2M ntfs_2MiB.img
mkntfs -q -F -f -L TESTFILES -s 512 -c 4096 ntfs_2MiB.img 2>/dev/null
ntfscp -q ntfs_2MiB.img "$src/lorem1.txt" lorem1.txt
ntfscp -q ntfs_2MiB.img "$src/dir/lorem2.txt" lorem2.txt
rm -f exfat_empty_8MiB.img && truncate -s 8M exfat_empty_8MiB.img
mkfs.exfat -q -L TESTFILES exfat_empty_8MiB.img

echo ewf
rm -f gpt_disk_fat12_partition.E01
ewfacquire -q -u -t "$tmp/gpt_disk_fat12_partition" -f encase6 -c deflate:best -C test-files -D 'GPT disk with FAT12' \
  -e 'Test Files' -E 1 -N 'disk_image/gpt_disk_fat12_partition.img' gpt_disk_fat12_partition.img >/dev/null
cp "$tmp/gpt_disk_fat12_partition.E01" .

echo luks
# LUKS with a known volume key, then the FAT image encrypted into the payload with aes-xts-plain64.
python3 -c 'import hashlib, sys; sys.stdout.buffer.write(hashlib.sha512(b"test-files").digest())' > "$tmp/volume.key"
printf p4ssw0rd > "$tmp/pass"
for type in luks1 luks2; do
  out="${type}_p4ssw0rd_fat12.img"
  rm -f "$out" && truncate -s 3M "$out"
  if [ "$type" = luks1 ]; then
    cryptsetup luksFormat -q --type luks1 --cipher aes-xts-plain64 --key-size 512 --hash sha256 \
      --pbkdf-force-iterations 1000 --volume-key-file "$tmp/volume.key" --key-file "$tmp/pass" "$out"
  else
    cryptsetup luksFormat -q --type luks2 --cipher aes-xts-plain64 --key-size 512 --pbkdf argon2id \
      --pbkdf-memory 32 --pbkdf-force-iterations 4 --pbkdf-parallel 1 --luks2-metadata-size 16k \
      --luks2-keyslots-size 256k --label TESTFILES --volume-key-file "$tmp/volume.key" --key-file "$tmp/pass" "$out"
  fi
  offset=$(cryptsetup luksDump "$out" | awk '/^Payload offset:/ {print $3 * 512} /offset: .*\[bytes\]/ && !o {o=$2} END {if (o) print o}' | head -1)
  python3 - "$out" "$offset" "$tmp/volume.key" fat12_128KiB.img <<'PY'
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
path, offset, key, plain = sys.argv[1], int(sys.argv[2]), open(sys.argv[3], 'rb').read(), open(sys.argv[4], 'rb').read()
with open(path, 'r+b') as f:
    f.seek(offset)
    for n in range(len(plain) // 512):
        enc = Cipher(algorithms.AES(key), modes.XTS(n.to_bytes(16, 'little'))).encryptor()
        f.write(enc.update(plain[n * 512:(n + 1) * 512]) + enc.finalize())
    f.truncate(offset + len(plain))
PY
  cryptsetup open --test-passphrase --key-file "$tmp/pass" "$out" && echo "$out: passphrase ok, payload at $offset"
done

echo verify
e2ls() { debugfs -R "ls -l $2" "$1" 2>/dev/null | grep lorem; }
e2ls ext4_4MiB.img / ; e2ls ext4_4MiB.img /dir
btrfs inspect-internal dump-tree btrfs.img | grep -c lorem
ntfsls ntfs_2MiB.img
ewfverify -q gpt_disk_fat12_partition.E01 | tail -2
for f in edge_case/gpt_*.img; do echo "== $f"; sgdisk -v "$f" 2>&1 | grep -iE 'problem|crc|corrupt|ok|no problems' | head -3; done
mdir -i edge_case/fat12_deleted_file_recoverable.img ::
