#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy", "tifffile", "pidng"]
# ///
# DNG (camera raw), BigTIFF, WMF, Windows cursors (.cur, .ani) and Apple CgBI PNG.
import io
import struct
import zlib
from pathlib import Path

import numpy as np
import tifffile
from PIL import Image
from pidng.core import RAW2DNG, DNGTags, Tag
from pidng.defs import CFAPattern, DNGVersion, PhotometricInterpretation

out = Path(__file__).resolve().parent.parent
blue = Image.open(out / 'blue_200x200.png').convert('RGB')

# DNG: 64x64 RGGB Bayer mosaic of a blue frame with a red square, 12-bit
height = width = 64
rgb = np.zeros((height, width, 3), dtype=np.uint16)
rgb[:, :] = (200, 400, 3000)
rgb[16:48, 16:48] = (3500, 300, 200)
bayer = np.zeros((height, width), dtype=np.uint16)
bayer[0::2, 0::2] = rgb[0::2, 0::2, 0]
bayer[0::2, 1::2] = rgb[0::2, 1::2, 1]
bayer[1::2, 0::2] = rgb[1::2, 0::2, 1]
bayer[1::2, 1::2] = rgb[1::2, 1::2, 2]
tags = DNGTags()
for tag, value in [(Tag.ImageWidth, width), (Tag.ImageLength, height), (Tag.TileWidth, width), (Tag.TileLength, height),
                   (Tag.Orientation, 1), (Tag.PhotometricInterpretation, PhotometricInterpretation.Color_Filter_Array),
                   (Tag.SamplesPerPixel, 1), (Tag.BitsPerSample, 12), (Tag.CFARepeatPatternDim, [2, 2]),
                   (Tag.CFAPattern, CFAPattern.RGGB), (Tag.BlackLevel, 0), (Tag.WhiteLevel, 4095),
                   (Tag.ColorMatrix1, [[1, 1], [0, 1], [0, 1], [0, 1], [1, 1], [0, 1], [0, 1], [0, 1], [1, 1]]),
                   (Tag.CalibrationIlluminant1, 21), (Tag.AsShotNeutral, [[1, 1], [1, 1], [1, 1]]),
                   (Tag.Make, 'Test Files'), (Tag.Model, 'Synthetic Bayer'), (Tag.DNGVersion, DNGVersion.V1_4),
                   (Tag.DNGBackwardVersion, DNGVersion.V1_2), (Tag.PreviewColorSpace, 2)]:
    tags.set(tag, value)
converter = RAW2DNG()
converter.options(tags, path='', compress=False)
converter.convert(bayer, filename=str(out / 'blue_red_square_64x64_rggb'))

# BigTIFF (64-bit offsets)
tifffile.imwrite(out / 'blue_200x200_bigtiff.tif', np.asarray(blue), bigtiff=True, photometric='rgb', compression='zlib')

# WMF: Aldus placeable header + blue filled rectangle
records = []


def record(function, *params):
    records.append(struct.pack('<IH', 3 + len(params), function) + struct.pack(f'<{len(params)}h', *params))


record(0x020C, 200, 200)  # SetWindowExt (y, x)
record(0x020B, 0, 0)  # SetWindowOrg
record(0x02FC, 0, 0xFF0000 & 0xFFFF, 0x00FF, 0)  # CreateBrushIndirect: BS_SOLID, COLORREF 0x00FF0000 (blue)
record(0x012D, 0)  # SelectObject
record(0x041B, 200, 200, 0, 0)  # Rectangle (bottom, right, top, left)
records.append(struct.pack('<IH', 3, 0))  # EOF
body = b''.join(records)
size_words = (18 + len(body)) // 2
max_record = max(len(r) for r in records) // 2
wmf_header = struct.pack('<HHHIHIH', 1, 9, 0x0300, size_words, 1, max_record, 0)
placeable = struct.pack('<IHhhhhHI', 0x9AC6CDD7, 0, 0, 0, 200, 200, 1440, 0)
checksum = 0
for (word,) in struct.iter_unpack('<H', placeable[:20]):
    checksum ^= word
(out / 'blue_square.wmf').write_bytes(placeable[:20] + struct.pack('<H', checksum) + wmf_header + body)


# Cursor: ICO with type 2 and a hotspot; animated cursor: RIFF ACON with three cursors
def cursor(color, hotspot=(0, 0)):
    buffer = io.BytesIO()
    Image.new('RGBA', (32, 32), color).save(buffer, 'ICO', sizes=[(32, 32)], bitmap_format='bmp')
    data = bytearray(buffer.getvalue())
    struct.pack_into('<H', data, 2, 2)
    struct.pack_into('<HH', data, 10, *hotspot)
    return bytes(data)


(out / 'blue_32x32_hotspot_16_16.cur').write_bytes(cursor('blue', (16, 16)))
frames = [cursor(c, (16, 16)) for c in ('red', 'green', 'blue')]
anih = struct.pack('<9I', 36, len(frames), len(frames), 32, 32, 32, 1, 10, 1)
fram = b'fram' + b''.join(b'icon' + struct.pack('<I', len(f)) + f + b'\0' * (len(f) % 2) for f in frames)
chunks = b'anih' + struct.pack('<I', len(anih)) + anih + b'LIST' + struct.pack('<I', len(fram)) + fram
(out / 'red_green_blue_animated_32x32.ani').write_bytes(b'RIFF' + struct.pack('<I', 4 + len(chunks)) + b'ACON' + chunks)


# Apple CgBI PNG (Xcode "pngcrush -iphone"): CgBI chunk first, BGRA with premultiplied alpha, raw deflate without zlib header
def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))


rgba = np.asarray(blue.convert('RGBA'))
bgra = rgba[:, :, [2, 1, 0, 3]]
raw = b''.join(b'\0' + row.tobytes() for row in bgra)
compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
idat = compressor.compress(raw) + compressor.flush()
cgbi = (b'\x89PNG\r\n\x1a\n' + chunk(b'CgBI', struct.pack('>I', 0x50002002))
        + chunk(b'IHDR', struct.pack('>IIBBBBB', 200, 200, 8, 6, 0, 0, 0)) + chunk(b'IDAT', idat) + chunk(b'IEND', b''))
(out / 'blue_200x200_apple_cgbi.png').write_bytes(cgbi)
