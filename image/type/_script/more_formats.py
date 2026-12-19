#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "pillow-heif", "numpy", "pydicom", "astropy", "pikepdf"]
# ///
# DICOM (RGB secondary capture), FITS (RGB cube), OpenRaster (two layers), SVGZ, Lottie JSON, MPO stereo pair,
# KTX2 (RGBA8 sRGB, by hand), PDF-compatible Illustrator .ai, PICT v2 (by hand), HEIC with three images.
# Read back where a Python reader exists; KTX2 and PICT are checked in the image container.
import gzip
import io
import json
import struct
import zipfile
from pathlib import Path

import numpy as np
import pikepdf
import pydicom
from astropy.io import fits
from PIL import Image
from pillow_heif import register_heif_opener
from pydicom.dataset import Dataset, FileMetaDataset
from pydicom.uid import ExplicitVRLittleEndian, SecondaryCaptureImageStorage, generate_uid

register_heif_opener()
out = Path(__file__).resolve().parent.parent
BLUE = (0, 0, 255)
DATE = (2013, 6, 24, 0, 0, 0)
blue = np.zeros((200, 200, 3), dtype=np.uint8)
blue[...] = BLUE
square = blue.copy()
square[50:150, 50:150] = (255, 0, 0)


def dicom():
    meta = FileMetaDataset()
    meta.MediaStorageSOPClassUID = SecondaryCaptureImageStorage
    meta.MediaStorageSOPInstanceUID = generate_uid(entropy_srcs=['test_files blue_200x200 instance'])
    meta.TransferSyntaxUID = ExplicitVRLittleEndian
    ds = Dataset()
    ds.file_meta = meta
    ds.SOPClassUID, ds.SOPInstanceUID = meta.MediaStorageSOPClassUID, meta.MediaStorageSOPInstanceUID
    ds.StudyInstanceUID = generate_uid(entropy_srcs=['test_files blue_200x200 study'])
    ds.SeriesInstanceUID = generate_uid(entropy_srcs=['test_files blue_200x200 series'])
    ds.Modality, ds.ConversionType = 'OT', 'WSD'
    ds.PatientName, ds.PatientID = 'Test^Files', 'TF-0001'
    ds.StudyDate = ds.ContentDate = '20130624'
    ds.Rows, ds.Columns = 200, 200
    ds.SamplesPerPixel, ds.PhotometricInterpretation, ds.PlanarConfiguration = 3, 'RGB', 0
    ds.BitsAllocated, ds.BitsStored, ds.HighBit, ds.PixelRepresentation = 8, 8, 7, 0
    ds.PixelData = square.tobytes()
    ds.save_as(out / 'blue_red_square_200x200.dcm', enforce_file_format=True)
    assert (pydicom.dcmread(out / 'blue_red_square_200x200.dcm').pixel_array == square).all()


def fits_cube():
    hdu = fits.PrimaryHDU(np.flip(np.moveaxis(square, -1, 0), axis=1))  # FITS rows run bottom-up
    hdu.header['DATE'] = '2013-06-24'
    hdu.header['CTYPE3'] = ('RGB', 'plane order red, green, blue')
    hdu.writeto(out / 'blue_red_square_200x200_rgb_cube.fits', overwrite=True)
    with fits.open(out / 'blue_red_square_200x200_rgb_cube.fits') as check:
        assert check[0].data.shape == (3, 200, 200)


def png_bytes(array_or_image):
    image = Image.fromarray(array_or_image) if isinstance(array_or_image, np.ndarray) else array_or_image
    buffer = io.BytesIO()
    image.save(buffer, 'PNG')
    return buffer.getvalue()


def openraster():
    red = np.zeros((100, 100, 4), dtype=np.uint8)
    red[...] = (255, 0, 0, 255)
    stack = ('<?xml version="1.0" encoding="UTF-8"?>\n<image version="0.0.5" w="200" h="200" xres="72" yres="72">\n <stack>\n'
             '  <layer name="red square" src="data/layer1.png" x="50" y="50" opacity="1.0" visibility="visible"/>\n'
             '  <layer name="blue background" src="data/layer0.png" x="0" y="0" opacity="1.0" visibility="visible"/>\n </stack>\n</image>\n')
    with zipfile.ZipFile(out / 'blue_red_square_200x200.ora', 'w') as z:
        z.writestr(zipfile.ZipInfo('mimetype', DATE), 'image/openraster', compress_type=zipfile.ZIP_STORED)
        for name, data in (('stack.xml', stack.encode()), ('data/layer0.png', png_bytes(blue)), ('data/layer1.png', png_bytes(red)),
                           ('mergedimage.png', png_bytes(square)), ('Thumbnails/thumbnail.png', png_bytes(Image.fromarray(square).resize((128, 128))))):
            z.writestr(zipfile.ZipInfo(name, DATE), data, compress_type=zipfile.ZIP_DEFLATED)


def svgz():
    svg = (out / 'blue_square.svg').read_bytes()
    buffer = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buffer, mtime=0) as g:
        g.write(svg)
    (out / 'blue_square.svgz').write_bytes(buffer.getvalue())
    assert gzip.decompress(buffer.getvalue()) == svg


def lottie():
    def static(value):
        return {'a': 0, 'k': value}
    animation = {
        'v': '5.7.4', 'nm': 'test_files blue square', 'fr': 30, 'ip': 0, 'op': 60, 'w': 200, 'h': 200, 'ddd': 0, 'assets': [],
        'layers': [{
            'ddd': 0, 'ind': 1, 'ty': 4, 'nm': 'square', 'sr': 1, 'ip': 0, 'op': 60, 'st': 0, 'bm': 0,
            'ks': {'o': static(100), 'p': static([100, 100, 0]), 'a': static([0, 0, 0]), 's': static([100, 100, 100]),
                   'r': {'a': 1, 'k': [{'t': 0, 's': [0], 'i': {'x': [0.5], 'y': [0.5]}, 'o': {'x': [0.5], 'y': [0.5]}}, {'t': 60, 's': [90]}]}},
            'shapes': [{'ty': 'gr', 'nm': 'group', 'it': [
                {'ty': 'rc', 'nm': 'rect', 'd': 1, 's': static([100, 100]), 'p': static([0, 0]), 'r': static(0)},
                {'ty': 'fl', 'nm': 'fill', 'c': static([0, 0, 1, 1]), 'o': static(100), 'r': 1},
                {'ty': 'tr', 'p': static([0, 0]), 'a': static([0, 0]), 's': static([100, 100]), 'r': static(0), 'o': static(100)}]}],
        }],
    }
    (out / 'blue_square_rotating_lottie.json').write_text(json.dumps(animation, indent=1) + '\n')


def mpo():
    left, right = square.copy(), np.zeros_like(square)
    right[...] = BLUE
    right[50:150, 42:142] = (255, 0, 0)  # red square 8 px further left: stereo disparity
    Image.fromarray(left).save(out / 'stereo_pair_blue_red_square_200x200.mpo', save_all=True, append_images=[Image.fromarray(right)], quality=95)
    with Image.open(out / 'stereo_pair_blue_red_square_200x200.mpo') as check:
        assert check.format == 'MPO' and check.n_frames == 2


def ktx2():
    width = height = 200
    rgba = np.dstack([square, np.full((height, width), 255, np.uint8)]).tobytes()
    samples = b''.join(struct.pack('<HBB4sII', offset, 7, channel, b'\0' * 4, 0, 255)
                       for offset, channel in ((0, 0), (8, 1), (16, 2), (24, 15 | 0x10)))  # alpha: channel 15, qualifier linear (0x10)
    block = struct.pack('<IHHBBBB4s8s', 0, 2, 24 + len(samples), 1, 1, 2, 0, b'\0' * 4, bytes([4, 0, 0, 0, 0, 0, 0, 0])) + samples
    dfd = struct.pack('<I', 4 + len(block)) + block
    key_value = b'KTXwriter\0test_files more_formats.py\0'
    kvd = struct.pack('<I', len(key_value)) + key_value
    kvd += b'\0' * (-len(kvd) % 4)
    header_size = 12 + 4 * 9 + 4 * 4 + 8 * 2 + 8 * 3
    dfd_offset = header_size
    kvd_offset = dfd_offset + len(dfd)
    data_offset = kvd_offset + len(kvd)
    data_offset += -data_offset % 16
    header = (b'\xabKTX 20\xbb\r\n\x1a\n' + struct.pack('<9I', 43, 1, width, height, 0, 0, 1, 1, 0)
              + struct.pack("<4I", dfd_offset, len(dfd), kvd_offset, len(kvd)) + struct.pack('<2Q', 0, 0)
              + struct.pack('<3Q', data_offset, len(rgba), len(rgba)))
    assert len(header) == header_size
    body = header + dfd + kvd
    (out / 'blue_red_square_200x200_rgba8_srgb.ktx2').write_bytes(body + b'\0' * (data_offset - len(body)) + rgba)


def illustrator():
    pdf = pikepdf.new()
    content = b'q 0 0 1 rg 0 0 200 200 re f 1 0 0 rg 50 50 100 100 re f Q\n'
    metadata = (b'%!PS-Adobe-3.0 \r%%Creator: Adobe Illustrator(R) 24.0\r%%AI8_CreatorVersion: 24.0.0\r%%For: (test_files)\r'
                b'%%Title: (blue_red_square.ai)\r%%CreationDate: 6/24/2013 00:00\r%%BoundingBox: 0 0 200 200\r%%EndComments\r')
    private = pdf.make_stream(b'%AI24_ZStandard_Data placeholder: test_files, not real Illustrator private data\n')
    meta_stream = pdf.make_stream(metadata)
    page = pikepdf.Dictionary(Type=pikepdf.Name.Page, MediaBox=[0, 0, 200, 200], Contents=pdf.make_stream(content),
                              PieceInfo=pikepdf.Dictionary(Illustrator=pikepdf.Dictionary(
                                  LastModified=pikepdf.String('D:20130624000000Z'),
                                  Private=pikepdf.Dictionary(AIMetaData=meta_stream, AIPrivateData1=private, NumBlock=1, ContainerVersion=12,
                                                             CreatorVersion=24, RoundtripVersion=24))))
    pdf.pages.append(pikepdf.Page(page))
    pdf.save(out / 'blue_red_square_pdf_compatible.ai', deterministic_id=True, min_version='1.6')


def packbits_literal(data):
    """PackBits with literal runs only (no repeats); ImageMagick rejects a PICT smaller than width*height/8 bytes."""
    return b''.join(bytes([len(data[i:i + 128]) - 1]) + data[i:i + 128] for i in range(0, len(data), 128))


def pict():
    """QuickDraw vector ops (PaintRect) followed by the same image as DirectBitsRect, for readers that only take bitmaps."""
    width = height = 200
    rect = lambda top, left, bottom, right: struct.pack('>4h', top, left, bottom, right)  # noqa: E731
    rows = b''
    for row in square:
        packed = packbits_literal(row[:, 0].tobytes() + row[:, 1].tobytes() + row[:, 2].tobytes())  # packType 4: R, G, B planes
        rows += struct.pack('>H', len(packed)) + packed
    rows += b'\0' * (len(rows) % 2)
    pixmap = (struct.pack('>HH', 0x009A, 0) + struct.pack('>H', 0x00FF)                                   # baseAddr 0x000000FF
              + struct.pack('>H', 0x8000 | width * 4) + rect(0, 0, height, width)
              + struct.pack('>HHIIIHHHHIII', 0, 4, 0, 72 << 16, 72 << 16, 16, 32, 3, 8, 0, 0, 0)
              + rect(0, 0, height, width) + rect(0, 0, height, width) + struct.pack('>H', 0) + rows)      # srcCopy
    ops = (struct.pack('>H', 0x0011) + struct.pack('>H', 0x02FF)                                        # version 2
           + struct.pack('>H', 0x0C00) + struct.pack('>hhII', -2, 0, 72 << 16, 72 << 16) + rect(0, 0, height, width) + b'\0' * 4
           + struct.pack('>H', 0x001E)                                                                  # DefHilite
           + struct.pack('>HH', 0x0001, 10) + rect(0, 0, height, width)                                 # clip region
           + struct.pack('>H', 0x001A) + struct.pack('>3H', 0, 0, 0xFFFF) + struct.pack('>H', 0x0031) + rect(0, 0, 200, 200)       # blue
           + struct.pack('>H', 0x001A) + struct.pack('>3H', 0xFFFF, 0, 0) + struct.pack('>H', 0x0031) + rect(50, 50, 150, 150)     # red
           + pixmap + struct.pack('>H', 0x00FF))
    picture = struct.pack('>H', 0) + rect(0, 0, height, width) + ops
    (out / 'blue_red_square_200x200.pict').write_bytes(b'\0' * 512 + picture)


def heic_collection():
    frames = [Image.fromarray(array) for array in (square, blue, np.full((200, 200, 3), (0, 160, 0), np.uint8))]
    frames[0].save(out / 'three_images_200x200.heic', save_all=True, append_images=frames[1:], quality=90)
    with Image.open(out / 'three_images_200x200.heic') as check:
        assert check.n_frames == 3


if __name__ == '__main__':
    for step in (dicom, fits_cube, openraster, svgz, lottie, mpo, ktx2, illustrator, pict, heic_collection):
        step()
        print(step.__name__)
