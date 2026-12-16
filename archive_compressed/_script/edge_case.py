#!/usr/bin/env python3
import io
import tarfile
import zipfile
from pathlib import Path

base = Path(__file__).resolve().parent.parent
src = base / '_sourcefiles'
out = base / 'edge_case'
out.mkdir(exist_ok=True)
lorem = (src / 'lorem1.txt').read_bytes()
evil = b'written outside the extraction folder\n'


def tar_file(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


with zipfile.ZipFile(out / 'zip_slip_parent_path.zip', 'w', zipfile.ZIP_DEFLATED) as zf:
    zf.writestr('lorem1.txt', lorem)
    zf.writestr('../../evil.txt', evil)

with tarfile.open(out / 'tar_slip_parent_path.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    tar_file(tar, 'lorem1.txt', lorem)
    tar_file(tar, '../../evil.txt', evil)

with tarfile.open(out / 'tar_absolute_path.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    tar_file(tar, 'lorem1.txt', lorem)
    tar_file(tar, '/tmp/evil.txt', evil)

with tarfile.open(out / 'tar_symlink_outside.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    link = tarfile.TarInfo('passwd')
    link.type = tarfile.SYMTYPE
    link.linkname = '/etc/passwd'
    tar.addfile(link)

# Symlink to a folder outside, then a file written through it
with tarfile.open(out / 'tar_symlink_write_through.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    link = tarfile.TarInfo('tmp')
    link.type = tarfile.SYMTYPE
    link.linkname = '/tmp'
    tar.addfile(link)
    tar_file(tar, 'tmp/evil.txt', evil)

inner = io.BytesIO()
with zipfile.ZipFile(inner, 'w', zipfile.ZIP_DEFLATED) as zf:
    zf.writestr('lorem1.txt', lorem)
with tarfile.open(out / 'nested_zip_in.tar.gz', 'w:gz', format=tarfile.PAX_FORMAT) as tar:
    tar_file(tar, 'inner.zip', inner.getvalue())

with zipfile.ZipFile(out / 'empty.zip', 'w'):
    pass

with tarfile.open(out / 'empty.tar', 'w', format=tarfile.PAX_FORMAT):
    pass

full = (base / 'compressed' / '2_files_lorem.zip').read_bytes()
(out / 'truncated.zip').write_bytes(full[: len(full) // 2])

with zipfile.ZipFile(out / 'unicode_filenames.zip', 'w', zipfile.ZIP_DEFLATED) as zf:
    for name in ('blåbærsyltetøy.txt', 'Grüße.txt', '日本語.txt', 'مرحبا.txt', 'emoji_\U0001F600.txt', 'é_combining.txt'):
        zf.writestr(name, lorem)
