#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["pyzipper"]
# ///
import bz2
import gzip
import lzma
import os
import random
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
import zlib
from compression import zstd
from pathlib import Path

import pyzipper

base = Path(__file__).resolve().parent.parent
src = base / '_sourcefiles'
out = base / 'compressed'
files = ['lorem1.txt', 'lorem2.txt']
password = 'p4ssw0rd'


def normalize(info):
    info.uid = info.gid = 0
    info.uname = info.gname = ''
    return info


for ext, mode in (('gz', 'w:gz'), ('bz2', 'w:bz2'), ('xz', 'w:xz'), ('zst', 'w:zst')):
    with tarfile.open(out / f'2_files_lorem.tar.{ext}', mode) as tar:
        for name in files:
            tar.add(src / name, arcname=name, filter=normalize)

(out / '1_file_lorem.txt.gz').write_bytes(gzip.compress((src / files[0]).read_bytes(), mtime=0))

zipcrypto = out / '2_files_lorem_zipcrypto_p4ssw0rd.zip'
zipcrypto.unlink(missing_ok=True)
subprocess.run(['zip', '-q', '-j', '-P', password, zipcrypto, *(src / name for name in files)], check=True)

with pyzipper.AESZipFile(out / '2_files_lorem_aes256_p4ssw0rd.zip', 'w', compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
    zf.setpassword(password.encode())
    for name in files:
        zf.write(src / name, arcname=name)

# Single-file compressors

lorem = (src / files[0]).read_bytes()
(out / '1_file_lorem.txt.bz2').write_bytes(bz2.compress(lorem))
(out / '1_file_lorem.txt.xz').write_bytes(lzma.compress(lorem))
(out / '1_file_lorem.txt.lzma').write_bytes(lzma.compress(lorem, format=lzma.FORMAT_ALONE))
(out / '1_file_lorem.txt.zst').write_bytes(zstd.compress(lorem))
(out / '1_file_lorem.txt.br').write_bytes(subprocess.run(['brotli', '-c'], input=lorem, capture_output=True, check=True).stdout)
(out / '1_file_lorem.txt.lz4').write_bytes(subprocess.run(['lz4', '-c', '-q'], input=lorem, capture_output=True, check=True).stdout)
(out / '1_file_lorem.txt.Z').write_bytes(subprocess.run(['compress', '-c', '-f'], input=lorem, capture_output=True, check=True).stdout)
(out / '1_file_lorem.txt.zlib').write_bytes(zlib.compress(lorem))

# More archive formats

archive = base / 'archive'
stage = Path(tempfile.mkdtemp())
for name in files:
    (stage / name).write_bytes((src / name).read_bytes())
    os.utime(stage / name, (1372032000, 1372032000))
for name, format_ in (('2_files_lorem.cpio', 'newc'), ('2_files_lorem.pax', 'pax'), ('2_files_lorem_ustar.tar', 'ustar'), ('2_files_lorem_gnu.tar', 'gnutar'), ('2_files_lorem.xar', 'xar'), ('2_files_lorem.shar', 'shar')):
    subprocess.run(['bsdtar', '-c', '--format', format_, '--uid', '0', '--gid', '0', '--uname', '', '--gname', '', '-f', archive / name, '-C', stage, *files], check=True)
# Unix ar (common format, as used by .deb); macOS ar adds a symbol table and refuses non-object members
ar = b'!<arch>\n'
for name in files:
    data = (src / name).read_bytes()
    ar += f'{name + "/":<16}{1372032000:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n'.encode() + data + b'\n' * (len(data) % 2)
(archive / '2_files_lorem.a').write_bytes(ar)
iso = archive / '2_files_lorem.iso'
iso.unlink(missing_ok=True)
subprocess.run(['xorriso', '-as', 'mkisofs', '-quiet', '-V', 'TEST_FILES', '-J', '-R', '--modification-date=2013062400000000', '-o', iso, stage], check=True)

with zipfile.ZipFile(archive / '2_files_lorem_zip64.zip', 'w', zipfile.ZIP_DEFLATED) as zf:
    for name in files:
        with zf.open(zipfile.ZipInfo(name, (2013, 6, 24, 0, 0, 0)), 'w', force_zip64=True) as entry:
            entry.write((src / name).read_bytes())
with zipfile.ZipFile(archive / '2_files_lorem_with_comment.zip', 'w', zipfile.ZIP_DEFLATED) as zf:
    zf.comment = b'zip archive comment from test_files'
    for name in files:
        info = zipfile.ZipInfo(name, (2013, 6, 24, 0, 0, 0))
        info.comment = f'file comment for {name}'.encode()
        zf.writestr(info, (src / name).read_bytes(), zipfile.ZIP_DEFLATED)

# Split zip: Info-ZIP needs at least 64 KiB per part, so use incompressible data
random_file = stage / 'random_150KiB.bin'
random_file.write_bytes(random.Random(17).randbytes(150 * 1024))
os.utime(random_file, (1372032000, 1372032000))
for old in archive.glob('random_150KiB_split.*'):
    old.unlink()
subprocess.run(['zip', '-q', '-X', '-0', '-s', '64k', archive / 'random_150KiB_split.zip', random_file.name], cwd=stage, check=True)
shutil.rmtree(stage)
