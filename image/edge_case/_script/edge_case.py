#!/usr/bin/env python3
import struct
import zlib
from pathlib import Path

base = Path(__file__).resolve().parent.parent
image = base.parent


def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))


png = (image / 'type' / 'blue_200x200.png').read_bytes()
(base / 'truncated_blue_200x200.png').write_bytes(png[: len(png) // 2])

# 50000x50000 1-bit grayscale, all black: ~312 MB decoded, a few hundred KB on disk
width = height = 50000
row = b'\x00' * (1 + width // 8)
compressor = zlib.compressobj(9)
idat = b''.join(compressor.compress(row) for _ in range(height)) + compressor.flush()
ihdr = struct.pack('>IIBBBBB', width, height, 1, 0, 0, 0, 0)
(base / 'decompression_bomb_50000x50000.png').write_bytes(
    b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', idat) + chunk(b'IEND', b'')
)
