#!/usr/bin/env python3
import gzip
import io
import tarfile
import warnings
import zipfile
import zlib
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

DATE = (2013, 6, 24, 0, 0, 0)


def zip_entry(name, mode=0o100644):
    info = zipfile.ZipInfo(name, DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = mode << 16
    info.create_system = 3
    return info


def zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as zf:
        for name, data in entries:
            zf.writestr(zip_entry(name), data)
    return buffer.getvalue()


# Decompression bombs: nested 42.zip-style (16 x 16 x 16 x 4 MiB = 16 GiB) and a single 1 GiB gzip
leaf = zip_bytes([('zeros_4MiB.bin', bytes(4 * 1024 * 1024))])
layer = leaf
for depth in range(3):
    layer = zip_bytes([(f'layer{depth}_{index:02d}.zip', layer) for index in range(16)])
(out / 'zip_bomb_nested_16GiB.zip').write_bytes(layer)

compressor = zlib.compressobj(9, zlib.DEFLATED, 31)
chunk = bytes(1024 * 1024)
gz = b''.join(compressor.compress(chunk) for _ in range(1024)) + compressor.flush()
(out / 'gzip_bomb_1GiB_zeros.gz').write_bytes(gz)
(out / 'gzip_bomb_1GiB_zeros_double.gz.gz').write_bytes(gzip.compress(gz, mtime=0))

# Zip parser confusion
with zipfile.ZipFile(out / 'zip_duplicate_entries.zip', 'w') as zf, warnings.catch_warnings(category=UserWarning, action='ignore'):
    zf.writestr(zip_entry('lorem.txt'), lorem)
    zf.writestr(zip_entry('lorem.txt'), evil)
with zipfile.ZipFile(out / 'zip_absolute_path.zip', 'w') as zf:
    zf.writestr(zip_entry('/tmp/evil.txt'), evil)
with zipfile.ZipFile(out / 'zip_slip_backslash_windows.zip', 'w') as zf:
    zf.writestr(zip_entry('..\\..\\evil.txt'), evil)
    zf.writestr(zip_entry('C:\\Windows\\Temp\\evil.txt'), evil)
with zipfile.ZipFile(out / 'zip_symlink_outside.zip', 'w') as zf:
    info = zip_entry('passwd', 0o120777)
    info.compress_type = zipfile.ZIP_STORED
    zf.writestr(info, '/etc/passwd')

# Local header says one name, central directory another
data = bytearray(zip_bytes([('innocent.txt', evil)]))
first = data.index(b'innocent.txt')
data[first:first + len('innocent.txt')] = b'evil_exe.bat'
(out / 'zip_local_central_name_mismatch.zip').write_bytes(bytes(data))

data = bytearray(zip_bytes([('lorem.txt', lorem)]))
central = data.index(b'PK\x01\x02')
data[central + 16:central + 20] = b'\xde\xad\xbe\xef'
data[14:18] = b'\xde\xad\xbe\xef'
(out / 'zip_crc_mismatch.zip').write_bytes(bytes(data))
(out / 'zip_with_prepended_data_sfx_style.zip').write_bytes(b'#!/bin/sh\necho self-extractor stub\nexit 0\n' + zip_bytes([('lorem.txt', lorem)]))


def tar_entry(tar, name, data=b'', **fields):
    info = tarfile.TarInfo(name)
    info.size, info.mtime, info.mode = len(data), 1372032000, 0o644
    for key, value in fields.items():
        setattr(info, key, value)
    tar.addfile(info, io.BytesIO(data) if data else None)


with tarfile.open(out / 'tar_hardlink_outside.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    tar_entry(tar, 'shadow', type=tarfile.LNKTYPE, linkname='/etc/shadow')
with tarfile.open(out / 'tar_device_and_fifo.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    tar_entry(tar, 'null', type=tarfile.CHRTYPE, devmajor=1, devminor=3)
    tar_entry(tar, 'sda', type=tarfile.BLKTYPE, devmajor=8, devminor=0)
    tar_entry(tar, 'fifo', type=tarfile.FIFOTYPE)
with tarfile.open(out / 'tar_setuid_world_writable.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    tar_entry(tar, 'setuid_root.sh', b'#!/bin/sh\nid\n', mode=0o4755, uid=0, gid=0, uname='root', gname='root')
    tar_entry(tar, 'world_writable/', type=tarfile.DIRTYPE, mode=0o777)
with tarfile.open(out / 'tar_huge_uid_and_future_mtime.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    tar_entry(tar, 'lorem.txt', lorem, uid=2 ** 32 + 1, gid=2 ** 32 + 1, mtime=253402300800)

# Awkward file names, only inside archives so the repo itself checks out everywhere
awkward = [
    'CON', 'NUL.txt', 'aux.c', 'COM1', 'LPT1.txt',
    'trailing_dot.', 'trailing_space ', ' leading_space', '-rf', '--help',
    'name\nwith_newline.txt', 'tab\tname.txt', 'control_\x01_char.txt', 'escape_\x1b[31mred.txt',
    'colon:name.txt', 'pipe|name.txt', 'star*question?.txt', 'angle<brackets>.txt', 'quote"name.txt', 'back\\slash.txt',
    'Readme.txt', 'README.txt', 'readme.TXT',
    'caf\u00e9_nfc.txt', 'cafe\u0301_nfd.txt',
    'invoice_\u202Efdp.exe', 'zero\u200bwidth.txt',
    '...', '.hidden', '$(touch pwned).txt', '`id`.txt', "single'quote.txt", '%s%n.txt', '~',
    'a' * 251 + '.txt', 'é' * 127 + '.t',
    '/'.join(['d'] * 100) + '/deep.txt',
]
with zipfile.ZipFile(out / 'awkward_filenames.zip', 'w') as zf:
    for name in awkward:
        zf.writestr(zip_entry(name), name.encode('utf-8', 'surrogateescape') + b'\n')
with tarfile.open(out / 'awkward_filenames.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    for name in awkward:
        tar_entry(tar, name, name.encode() + b'\n')
