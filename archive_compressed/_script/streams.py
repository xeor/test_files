#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["py7zr", "brotli", "lz4", "cramjam"]
# ///
# Compression stream edge cases, zip methods and newer single-file formats, SFX zip with a real PE stub,
# overlapping-entry zip bomb, more bombs, tar header/PAX confusion.
import bz2
import gzip
import io
import lzma
import struct
import tarfile
import tempfile
import zipfile
import zlib
from compression import zstd
from pathlib import Path

import brotli
import cramjam
import lz4.frame
import py7zr

base = Path(__file__).resolve().parent.parent
repo = base.parent
src = base / '_sourcefiles'
archive_dir, compressed_dir, edge = base / 'archive', base / 'compressed', base / 'edge_case'
files = {name: (src / name).read_bytes() for name in ('lorem1.txt', 'lorem2.txt')}
lorem = files['lorem1.txt']
MTIME = 1372032000
DATE = (2013, 6, 24, 0, 0, 0)
GiB = 1 << 30


def tar_bytes(entries=files, fmt=tarfile.PAX_FORMAT):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=fmt) as tar:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), MTIME, 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def gzip_member(data, **header):
    # RFC 1952 member with optional FEXTRA, FNAME, FCOMMENT, FHCRC.
    flags, extra = 0, b''
    if 'extra' in header:
        flags |= 4
        extra += struct.pack('<H', len(header['extra'])) + header['extra']
    if 'name' in header:
        flags |= 8
        extra += header['name'] + b'\0'
    if 'comment' in header:
        flags |= 16
        extra += header['comment'] + b'\0'
    head = struct.pack('<BBBBIBB', 0x1F, 0x8B, 8, flags | (2 if header.get('hcrc') else 0), MTIME, 0, 3) + extra
    if header.get('hcrc'):
        head += struct.pack('<H', zlib.crc32(head) & 0xFFFF)
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = c.compress(data) + c.flush()
    crc = header.get('crc', zlib.crc32(data))
    size = header.get('isize', len(data))
    return head + body + struct.pack('<II', crc, size & 0xFFFFFFFF)


def streams():
    half = len(lorem) // 2
    (edge / 'gzip_concatenated_members.gz').write_bytes(gzip_member(lorem[:half]) + gzip_member(lorem[half:]))
    (edge / 'gzip_header_fextra_fname_fcomment_fhcrc.gz').write_bytes(gzip_member(
        lorem, extra=b'TF' + struct.pack('<H', 4) + b'test', name='lorem1.txt'.encode('latin-1'),
        comment='Kommentar: blåbær'.encode('latin-1'), hcrc=True))
    (edge / 'gzip_trailing_garbage.gz').write_bytes(gzip_member(lorem) + b'\0' * 512 + b'GARBAGE AFTER MEMBER\n')
    (edge / 'gzip_wrong_isize_broken.gz').write_bytes(gzip_member(lorem, isize=len(lorem) + 1))
    (edge / 'gzip_wrong_crc_broken.gz').write_bytes(gzip_member(lorem, crc=zlib.crc32(lorem) ^ 1))
    (edge / 'xz_multi_stream_with_padding.xz').write_bytes(
        lzma.compress(lorem[:half]) + b'\0' * 8 + lzma.compress(lorem[half:], check=lzma.CHECK_SHA256))
    skippable = lambda n, payload: struct.pack('<II', 0x184D2A50 + n, len(payload)) + payload  # noqa: E731
    (edge / 'zstd_skippable_frames.zst').write_bytes(
        skippable(0, b'test-files metadata') + zstd.compress(lorem[:half]) + skippable(15, b'\0' * 16) +
        zstd.compress(lorem[half:]))
    big = (lorem * (300_000 // len(lorem) + 1))[:300_000]
    (edge / 'bzip2_multiple_blocks_and_streams.bz2').write_bytes(bz2.compress(big, 1) + bz2.compress(lorem, 9))


def formats():
    tar = tar_bytes()
    (compressed_dir / '2_files_lorem.tar.lz4').write_bytes(lz4.frame.compress(tar, content_checksum=True))
    (compressed_dir / '2_files_lorem.tar.br').write_bytes(brotli.compress(tar))
    (compressed_dir / '1_file_lorem.txt.sz').write_bytes(bytes(cramjam.snappy.compress(lorem)))
    (compressed_dir / '1_file_lorem.txt.snappy_raw').write_bytes(bytes(cramjam.snappy.compress_raw(lorem)))
    (compressed_dir / '1_file_lorem.txt.lz4_legacy').write_bytes(
        struct.pack('<I', 0x184C2102) + struct.pack('<I', len(blk := bytes(cramjam.lz4.compress_block(
            lorem, store_size=False)))) + blk)
    for method, name in [(zipfile.ZIP_BZIP2, 'bzip2'), (zipfile.ZIP_LZMA, 'lzma'), (zipfile.ZIP_ZSTANDARD, 'zstd')]:
        with zipfile.ZipFile(compressed_dir / f'2_files_lorem_method_{name}.zip', 'w', method) as z:
            for fname, data in files.items():
                info = zipfile.ZipInfo(fname, DATE)
                info.compress_type = method
                z.writestr(info, data)
    for old in compressed_dir.glob('2_files_lorem_encrypted_headers_p4ssw0rd.7z'):
        old.unlink()
    with py7zr.SevenZipFile(compressed_dir / '2_files_lorem_encrypted_headers_p4ssw0rd.7z', 'w', password='p4ssw0rd',
                            header_encryption=True) as archive:
        for fname, data in files.items():
            archive.writestr(data, fname)

    # Self-extracting style: hello world PE + zip with offsets adjusted (like `zip -A`): runs and unzips.
    stub = (repo / 'binary' / 'executable' / 'c_hello_world_windows_pe_x86_64.exe').read_bytes()
    buf = io.BytesIO()
    buf.write(stub)
    with zipfile.ZipFile(buf, 'a') as z:
        for fname, data in files.items():
            z.writestr(zipfile.ZipInfo(fname, DATE), data, zipfile.ZIP_DEFLATED)
    (archive_dir / '2_files_lorem_sfx_pe_x86_64.exe').write_bytes(buf.getvalue())


def overlapping_zip_bomb(entries=2000, kernel_size=10_000_000):
    # Every central directory entry points at the same local file: no recursion, entries * kernel_size output.
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    kernel = c.compress(b'\0' * kernel_size) + c.flush()
    crc = zlib.crc32(b'\0' * kernel_size)
    name = b'0'
    local = struct.pack('<IHHHHHIIIHH', 0x04034B50, 20, 0, 8, 0, 0x42D8, crc, len(kernel), kernel_size, len(name), 0)
    data = local + name + kernel
    central = b''
    for i in range(entries):
        n = f'{i:04}'.encode()
        central += struct.pack('<IHHHHHHIIIHHHHHII', 0x02014B50, 20, 20, 0, 8, 0, 0x42D8, crc, len(kernel), kernel_size,
                               len(n), 0, 0, 0, 0, 0, 0) + n
    eocd = struct.pack('<IHHHHIIH', 0x06054B50, 0, 0, entries, entries, len(central), len(data), 0)
    return data + central + eocd


def bombs():
    (edge / 'zip_bomb_overlapping_entries_20GB.zip').write_bytes(overlapping_zip_bomb())
    zeros = b'\0' * (64 << 20)
    xz = lzma.LZMACompressor(preset=9)
    zs = zstd.ZstdCompressor(level=19)
    br = brotli.Compressor(quality=11)
    out = {'xz': bytearray(), 'zst': bytearray(), 'br': bytearray()}
    for _ in range(GiB // len(zeros)):
        out['xz'] += xz.compress(zeros)
        out['zst'] += zs.compress(zeros)
        out['br'] += br.process(zeros)
    out['xz'] += xz.flush()
    out['zst'] += zs.flush()
    out['br'] += br.finish()
    for ext, data in out.items():
        (edge / f'{ext}_bomb_1GiB_zeros.{ext}').write_bytes(bytes(data))
    path = edge / '7z_bomb_1GiB_zeros.7z'
    if path.exists():
        path.unlink()
    with tempfile.TemporaryDirectory() as tmp:
        sparse = Path(tmp) / 'zeros.bin'
        with sparse.open('wb') as f:
            f.truncate(GiB)
        with py7zr.SevenZipFile(path, 'w', filters=[{'id': py7zr.FILTER_LZMA2, 'preset': 9}]) as archive:
            archive.write(sparse, 'zeros.bin')


def tar_confusion():
    # PAX path record says one name, the ustar header another: tools that ignore PAX extract a different file.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo('harmless.txt')
        info.size, info.mtime = len(lorem), MTIME
        info.pax_headers = {'path': '../pax_path_escape.txt'}
        tar.addfile(info, io.BytesIO(lorem))
    data = bytearray(buf.getvalue())
    (edge / 'tar_pax_path_differs_from_header_name.tar').write_bytes(bytes(data))

    # PAX size overrides the header size: header says 10 bytes, the member really has len(lorem).
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo('lorem.txt')
        info.size, info.mtime = len(lorem), MTIME
        info.pax_headers = {'size': str(len(lorem)), 'comment': 'header size field is 10'}
        tar.addfile(info, io.BytesIO(lorem))
        second = tarfile.TarInfo('second.txt')
        second.size, second.mtime = 6, MTIME
        tar.addfile(second, io.BytesIO(b'second'))
    data = bytearray(buf.getvalue())
    offset = data.index(b'lorem.txt\0')
    header = offset
    data[header + 124:header + 136] = b'%011o\0' % 10
    checksum = sum(data[header:header + 148]) + 8 * 32 + sum(data[header + 156:header + 512])
    data[header + 148:header + 156] = b'%06o\0 ' % checksum
    (edge / 'tar_pax_size_overrides_header_size.tar').write_bytes(bytes(data))

    long_name = 'gnu_long_name/' + 'd' * 120 + '/' + 'f' * 120 + '.txt'
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.GNU_FORMAT) as tar:
        info = tarfile.TarInfo(long_name)
        info.size, info.mtime = len(lorem), MTIME
        tar.addfile(info, io.BytesIO(lorem))
        link = tarfile.TarInfo('gnu_long_link')
        link.type, link.linkname, link.mtime = tarfile.SYMTYPE, long_name, MTIME
        tar.addfile(link)
    (archive_dir / 'tar_gnu_long_name_and_long_link.tar').write_bytes(buf.getvalue())

    # Two zips in one file: stream readers (local headers from the start) see A, central-directory readers see B.
    def zip_of(entries):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
            for n, d in entries.items():
                z.writestr(zipfile.ZipInfo(n, DATE), d)
        return b.getvalue()
    a = zip_of({'readme.txt': b'archive A: shown by streaming unzip\n'})
    b = zip_of({'readme.txt': b'archive B: shown by central directory readers\n', 'payload.sh': b'echo test-files\n'})
    eocd_a = a.rindex(b'PK\5\6')
    (edge / 'zip_two_archives_stream_vs_central_directory.zip').write_bytes(a[:eocd_a] + b)


def main():
    streams()
    formats()
    tar_confusion()
    bombs()


if __name__ == '__main__':
    main()
