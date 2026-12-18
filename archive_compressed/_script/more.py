#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["pyzipper", "py7zr", "cabarchive"]
# ///
# More archive formats (CAB, LZH, multi-volume 7z, zstd with dictionary) and zip/tar structure variants.
import io
import struct
import tarfile
import zipfile
from compression import zstd
from pathlib import Path

import py7zr
import pyzipper
from cabarchive import CabArchive, CabFile

base = Path(__file__).resolve().parent.parent
src = base / '_sourcefiles'
archive_dir, compressed_dir, edge = base / 'archive', base / 'compressed', base / 'edge_case'
files = {name: (src / name).read_bytes() for name in ('lorem1.txt', 'lorem2.txt')}
MTIME = 1372032000
DATE = (2013, 6, 24, 0, 0, 0)

# CAB (uncompressed folder)
cab = CabArchive()
for name, data in files.items():
    cab[name] = CabFile(data)
(archive_dir / '2_files_lorem.cab').write_bytes(cab.save())


# LZH, -lh0- (stored), level 2 headers
def lzh_entry(name, data):
    crc = 0
    for byte in data:  # CRC-16/ARC
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    # Level 2: 24 fixed bytes, then extended headers; each is size(2) [type(1) data], the size field of the next one ends it
    extensions = struct.pack('<HB', 3 + len(name), 0x01) + name.encode() + struct.pack('<H', 0)
    header = struct.pack('<H5sIIIBBHB', 24 + len(extensions), b'-lh0-', len(data), len(data), MTIME, 0x20, 2, crc, ord('U'))
    header += extensions
    return header + data


(archive_dir / '2_files_lorem.lzh').write_bytes(b''.join(lzh_entry(n, d) for n, d in files.items()) + b'\0')

# 7z split into 256-byte volumes (.7z.001, .7z.002, ...): 7-Zip volumes are a plain byte split
for old in archive_dir.glob('2_files_lorem_multivolume.7z.*'):
    old.unlink()
buffer = io.BytesIO()
with py7zr.SevenZipFile(buffer, 'w') as archive:
    for name, data in files.items():
        archive.writestr(data, name)
whole = buffer.getvalue()
for number, start in enumerate(range(0, len(whole), 256), 1):
    (archive_dir / f'2_files_lorem_multivolume.7z.{number:03d}').write_bytes(whole[start:start + 256])

# zstd with a trained dictionary (decompressing needs the dictionary)
samples = [line.encode() for name in files for line in files[name].decode().split('. ')] * 20
dictionary = zstd.train_dict(samples, 1024)
(compressed_dir / 'lorem_zstd_dictionary.dict').write_bytes(dictionary.dict_content)
(compressed_dir / '1_file_lorem.txt.dict.zst').write_bytes(zstd.compress(files['lorem1.txt'], zstd_dict=dictionary))


def zip_info(name, cls=zipfile.ZipInfo, **kw):
    info = cls(name, DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    for key, value in kw.items():
        setattr(info, key, value)
    return info


class Unseekable(io.RawIOBase):
    def __init__(self):
        self.buffer = bytearray()

    def writable(self):
        return True

    def write(self, data):
        self.buffer += data
        return len(data)


# Streamed zip: sizes and CRC only in data descriptors after each entry (general purpose bit 3)
stream = Unseekable()
with zipfile.ZipFile(stream, 'w') as archive:
    for name, data in files.items():
        with archive.open(zip_info(name), 'w') as entry:
            entry.write(data)
(edge / 'zip_streamed_data_descriptors.zip').write_bytes(stream.buffer)

# Only directory entries, no files
with zipfile.ZipFile(edge / 'zip_directories_only.zip', 'w') as archive:
    for name in ('a/', 'a/b/', 'a/b/c/', 'empty/'):
        info = zipfile.ZipInfo(name, DATE)
        info.external_attr = (0o40755 << 16) | 0x10
        archive.writestr(info, b'')

# One AES-encrypted and one plain entry in the same archive
with pyzipper.AESZipFile(edge / 'zip_mixed_encrypted_and_plain_p4ssw0rd.zip', 'w', compression=pyzipper.ZIP_DEFLATED) as archive:
    archive.writestr(zip_info('plain_lorem1.txt', pyzipper.AESZipFile.zipinfo_cls), files['lorem1.txt'])
    archive.setpassword(b'p4ssw0rd')
    archive.setencryption(pyzipper.WZ_AES, nbits=256)
    archive.writestr(zip_info('encrypted_lorem2.txt', pyzipper.AESZipFile.zipinfo_cls), files['lorem2.txt'])

# Unix extra fields: extended timestamp (UT, 0x5455) and uid/gid (ux, 0x7875), mode 0755, a symlink
with zipfile.ZipFile(edge / 'zip_unix_extra_fields_mode_uid_symlink.zip', 'w') as archive:
    ut = struct.pack('<HHBI', 0x5455, 5, 1, MTIME)
    ux = struct.pack('<HHBBIBI', 0x7875, 11, 1, 4, 1000, 4, 1000)
    script = zip_info('run.sh', external_attr=(0o100755 << 16), create_system=3, extra=ut + ux)
    archive.writestr(script, b'#!/bin/sh\necho test_files\n')
    link = zip_info('link_to_run.sh', external_attr=(0o120777 << 16), create_system=3, compress_type=zipfile.ZIP_STORED)
    archive.writestr(link, b'run.sh')


# tar with pax extended attributes (xattr, POSIX ACL, macOS quarantine) and a sparse file (pax 1.0 via bsdtar)
def tar_member(name, data, pax=None):
    info = tarfile.TarInfo(name)
    info.size, info.mtime, info.mode = len(data), MTIME, 0o644
    if pax:
        info.pax_headers = pax
    return info, io.BytesIO(data)


with tarfile.open(edge / 'tar_pax_xattrs_acl.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    tar.addfile(*tar_member('lorem1.txt', files['lorem1.txt'], {
        'SCHILY.xattr.user.test_files': 'xattr value',
        'SCHILY.xattr.com.apple.quarantine': '0083;51c78b00;Safari;',
        'SCHILY.acl.access': 'user::rw-,user:1000:r--,group::r--,mask::r--,other::---',
        'LIBARCHIVE.creationtime': str(MTIME)}))

# PAX sparse 1.0 (as GNU tar writes it): 1 MiB file, data only at both ends; the sparse map starts the member data
sparse_map = b'2\n0\n5\n1048573\n3\n'
sparse_map += b'\0' * (-len(sparse_map) % 512)
with tarfile.open(edge / 'tar_sparse_file_1MiB.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    tar.addfile(*tar_member('GNUSparseFile.0/sparse_1MiB.bin', sparse_map + b'start' + b'end', {
        'GNU.sparse.major': '1', 'GNU.sparse.minor': '0', 'GNU.sparse.name': 'sparse_1MiB.bin', 'GNU.sparse.realsize': '1048576'}))
