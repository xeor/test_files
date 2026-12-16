#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["pyzipper"]
# ///
import gzip
import subprocess
import tarfile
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
