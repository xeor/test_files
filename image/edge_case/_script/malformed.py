#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow"]
# ///
# Malformed and hostile images beyond PNG: bad CRC, chunk order, iCCP/zTXt zlib bombs, JPEG pixel flood, GIF with 10000
# frames and with frame offsets outside the screen, TIFF tile-size bomb and IFD loop, WebP/AVIF whose container size
# disagrees with the bitstream, ICO declaring 65535 entries, BMP with negative/INT_MIN height and a 2^31 palette.
# Pillow's behaviour per file (own process, 20 s limit) in expected.json.
import io
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from PIL import Image, features

base = Path(__file__).resolve().parent.parent
blue = (base.parent / 'type' / 'blue_200x200.png').read_bytes()
TIMEOUT = 20
written = {}


def write(name, data, note):
    (base / name).write_bytes(data)
    written[name] = note


def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))


def png_chunks(data):
    chunks, i = [], 8
    while i < len(data):
        length, = struct.unpack('>I', data[i:i + 4])
        chunks.append((data[i + 4:i + 8], data[i + 8:i + 8 + length]))
        i += 12 + length
    return chunks


def png(chunks):
    return b'\x89PNG\r\n\x1a\n' + b''.join(chunk(kind, body) for kind, body in chunks)


def deflate_zeros(mib):
    compressor = zlib.compressobj(9)
    block = b'\x00' * (1 << 20)
    return b''.join(compressor.compress(block) for _ in range(mib)) + compressor.flush()


def pngs():
    chunks = png_chunks(blue)
    bad = png(chunks)
    idat = bad.index(b'IDAT')
    length, = struct.unpack('>I', bad[idat - 4:idat])
    crc_at = idat + 4 + length
    write('png_bad_crc_idat.png', bad[:crc_at] + bytes(b ^ 0xFF for b in bad[crc_at:crc_at + 4]) + bad[crc_at + 4:],
          'IDAT CRC inverted; strict decoders reject, browsers usually ignore')
    ihdr = [c for c in chunks if c[0] == b'IHDR']
    rest = [c for c in chunks if c[0] not in (b'IHDR', b'IEND')]
    write('png_text_before_ihdr.png', png([(b'tEXt', b'Comment\x00IHDR is not the first chunk'), *ihdr, *rest, (b'IEND', b'')]),
          'tEXt before IHDR (IHDR must be first)')
    palette = Image.new('P', (64, 64), 1)
    palette.putpalette([0, 0, 0, 0, 0, 255])
    buffer = io.BytesIO()
    palette.save(buffer, 'PNG')
    pchunks = png_chunks(buffer.getvalue())
    reordered = [c for c in pchunks if c[0] == b'IHDR'] + [c for c in pchunks if c[0] == b'IDAT'] + [c for c in pchunks if c[0] == b'PLTE'] + [(b'IEND', b'')]
    write('png_plte_after_idat.png', png(reordered), 'palette image with PLTE after IDAT (must come before)')
    write('png_iccp_profile_32mib_zlib_bomb.png', png([*ihdr, (b'iCCP', b'bomb\x00\x00' + deflate_zeros(32)), *rest, (b'IEND', b'')]),
          'iCCP whose compressed profile inflates to 32 MiB of zeros')
    write('png_ztxt_128mib_zlib_bomb.png', png([*ihdr, (b'zTXt', b'Comment\x00\x00' + deflate_zeros(128)), *rest, (b'IEND', b'')]),
          'zTXt that inflates to 128 MiB')


def jpeg_flood():
    buffer = io.BytesIO()
    Image.new('RGB', (8, 8), (0, 0, 255)).save(buffer, 'JPEG', quality=90)
    data = bytearray(buffer.getvalue())
    sof = data.index(b'\xff\xc0')
    data[sof + 5:sof + 9] = struct.pack('>HH', 65500, 65500)
    write('jpeg_pixel_flood_65500x65500.jpg', bytes(data), '8x8 JPEG whose SOF0 claims 65500x65500 (12.9 GB RGB)')


def gif_header(width, height):
    return b'GIF89a' + struct.pack('<HHBBB', width, height, 0x80, 0, 0) + b'\x00\x00\x00\xff\xff\xff'


def gif_frame(left, top, width, height, delay=2):
    gce = b'\x21\xf9\x04\x00' + struct.pack('<H', delay) + b'\x00\x00'
    lzw = b'\x02\x02\x44\x01\x00'  # min code size 2, one pixel of colour 0
    return gce + b'\x2c' + struct.pack('<HHHHB', left, top, width, height, 0) + lzw


def gifs():
    loop = b'\x21\xff\x0bNETSCAPE2.0\x03\x01\x00\x00\x00'
    write('gif_10000_frames_1x1.gif', gif_header(1, 1) + loop + b''.join(gif_frame(0, 0, 1, 1) for _ in range(10000)) + b'\x3b',
          '10000 frames of 1x1, 20 ms each')
    write('gif_frame_offset_outside_screen.gif', gif_header(10, 10) + gif_frame(0, 0, 1, 1) + gif_frame(65000, 65000, 1, 1) + gif_frame(5, 5, 65535, 65535) + b'\x3b',
          'screen 10x10; frame 2 at (65000, 65000), frame 3 is 65535x65535 at (5, 5) with 1 pixel of data')


def tiff(entries, next_ifd=0, extra=b''):
    """Little-endian TIFF, one IFD at offset 8; entries: (tag, type, count, value as int)."""
    ifd = struct.pack('<H', len(entries)) + b''.join(struct.pack('<HHII', tag, kind, count, value) for tag, kind, count, value in sorted(entries))
    return b'II*\x00' + struct.pack('<I', 8) + ifd + struct.pack('<I', next_ifd) + extra


def tiffs():
    SHORT, LONG = 3, 4
    data_offset = 8 + 2 + 12 * 9 + 4
    write('tiff_tile_65520x65520_for_1x1_image.tif', tiff([
        (256, LONG, 1, 1), (257, LONG, 1, 1), (258, SHORT, 1, 8), (259, SHORT, 1, 1), (262, SHORT, 1, 1),
        (322, LONG, 1, 65520), (323, LONG, 1, 65520), (324, LONG, 1, data_offset), (325, LONG, 1, 1)], extra=b'\x80'),
          '1x1 grey image stored as one 65520x65520 tile (4 GiB tile buffer)')
    data_offset = 8 + 2 + 12 * 8 + 4
    write('tiff_ifd_loop.tif', tiff([
        (256, LONG, 1, 1), (257, LONG, 1, 1), (258, SHORT, 1, 8), (259, SHORT, 1, 1), (262, SHORT, 1, 1),
        (273, LONG, 1, data_offset), (278, LONG, 1, 1), (279, LONG, 1, 1)], next_ifd=8, extra=b'\x80'),
          'IFD0 next-IFD offset points back to IFD0 (infinite page list)')


def webp_avif():
    buffer = io.BytesIO()
    Image.new('RGB', (200, 200), (0, 0, 255)).save(buffer, 'WEBP', lossless=True)
    data = buffer.getvalue()
    assert data[12:16] == b'VP8L'
    vp8l = data[12:]
    vp8x = b'VP8X' + struct.pack('<I', 10) + b'\x00\x00\x00\x00' + (3999).to_bytes(3, 'little') + (3999).to_bytes(3, 'little')
    body = b'WEBP' + vp8x + vp8l
    write('webp_vp8x_canvas_4000x4000_bitstream_200x200.webp', b'RIFF' + struct.pack('<I', len(body)) + body,
          'VP8X canvas 4000x4000, VP8L bitstream 200x200')
    if features.check('avif'):
        buffer = io.BytesIO()
        Image.new('RGB', (200, 200), (0, 0, 255)).save(buffer, 'AVIF')
        data = bytearray(buffer.getvalue())
        ispe = data.index(b'ispe')
        assert struct.unpack('>II', data[ispe + 8:ispe + 16]) == (200, 200)
        data[ispe + 8:ispe + 16] = struct.pack('>II', 4000, 4000)
        write('avif_ispe_4000x4000_av1_200x200.avif', bytes(data), 'ispe property 4000x4000, AV1 sequence header 200x200')


def ico_bmp():
    bitmap = io.BytesIO()
    Image.new('RGB', (16, 16), (0, 0, 255)).save(bitmap, 'PNG')
    png_data = bitmap.getvalue()
    entry = struct.pack('<BBBBHHII', 16, 16, 0, 0, 1, 32, len(png_data), 6 + 16)
    write('ico_declares_65535_entries.ico', struct.pack('<HHH', 0, 1, 65535) + entry + png_data,
          'ICONDIR count 65535, one real entry (16x16 PNG); a parser trusting the count reads 1 MiB of entries past EOF')

    def bmp(width, height, bits=24, colours_used=0, pixels=b''):
        info = struct.pack('<IiiHHIIiiII', 40, width, height, 1, bits, 0, len(pixels), 2835, 2835, colours_used, 0)
        offset = 14 + 40
        return b'BM' + struct.pack('<IHHI', offset + len(pixels), 0, 0, offset) + info + pixels

    rows = [bytes((0, 0, 255) * 4), bytes((255, 0, 0) * 4)]  # BGR: red row, blue row
    write('bmp_negative_height_top_down_4x2.bmp', bmp(4, -2, pixels=rows[0] + rows[1]),
          'valid top-down BMP: height -2, top row red, bottom row blue')
    write('bmp_height_int_min.bmp', bmp(4, -2 ** 31, pixels=rows[0]), 'height -2147483648 (abs() overflows)')
    write('bmp_8bit_palette_2_31_colours.bmp', bmp(4, 1, bits=8, colours_used=2 ** 31, pixels=b'\x00' * 4),
          'biClrUsed 2147483648 for an 8-bit image (palette of 8 GiB)')


PILLOW = 'from PIL import Image; im = Image.open(path); im.load(); r = f"{im.format} {im.size[0]}x{im.size[1]} {im.mode}, frames {getattr(im, \'n_frames\', 1)}"'


def pillow_outcome(name):
    try:
        proc = subprocess.run([sys.executable, '-c', f'import sys; path = sys.argv[1]; {PILLOW}; print(r)', str(base / name)],
                              capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return f'timeout > {TIMEOUT} s'
    if proc.returncode:
        return {'error': proc.stderr.strip().splitlines()[-1].replace(str(base) + '/', '')[:200]}
    return proc.stdout.strip()


if __name__ == '__main__':
    for step in (pngs, jpeg_flood, gifs, tiffs, webp_avif, ico_bmp):
        step()
    version = Image.__version__
    expected = {name: {'what': note, f'Pillow {version} open + load': pillow_outcome(name)} for name, note in written.items()}
    for name, entry in expected.items():
        print(name, entry[f'Pillow {version} open + load'])
    (base / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
