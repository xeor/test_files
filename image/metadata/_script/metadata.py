#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "piexif"]
# ///
import io
import struct
from pathlib import Path

import piexif
from PIL import Image, ImageDraw, ImageOps
from PIL.PngImagePlugin import PngInfo

out = Path(__file__).resolve().parent.parent
orientation_dir = out / 'exif_orientation'
orientation_dir.mkdir(exist_ok=True)


def rational(value, denominator=10000):
    return (round(value * denominator), denominator)


def dms(value):
    value = abs(value)
    degrees = int(value)
    minutes = int((value - degrees) * 60)
    seconds = (value - degrees - minutes / 60) * 3600
    return ((degrees, 1), (minutes, 1), rational(seconds, 100))


# Upright reference: an "F" on white, so every orientation is distinguishable
upright = Image.new('RGB', (120, 160), 'white')
draw = ImageDraw.Draw(upright)
draw.rectangle((20, 20, 45, 140), fill='black')
draw.rectangle((45, 20, 100, 45), fill='black')
draw.rectangle((45, 70, 85, 95), fill='black')
draw.rectangle((0, 0, 119, 8), fill='red')

# What a viewer must apply for each orientation, and its inverse used to store the pixels
inverse = {
    1: None,
    2: Image.Transpose.FLIP_LEFT_RIGHT,
    3: Image.Transpose.ROTATE_180,
    4: Image.Transpose.FLIP_TOP_BOTTOM,
    5: Image.Transpose.TRANSPOSE,
    6: Image.Transpose.ROTATE_90,
    7: Image.Transpose.TRANSVERSE,
    8: Image.Transpose.ROTATE_270,
}
for orientation, transpose in inverse.items():
    stored = upright if transpose is None else upright.transpose(transpose)
    exif = Image.Exif()
    exif[0x0112] = orientation
    path = orientation_dir / f'orientation_{orientation}_upright_F_red_bar_on_top.jpg'
    stored.save(path, exif=exif, quality=95)
    shown = ImageOps.exif_transpose(Image.open(path))
    assert shown.size == upright.size, orientation

blue = Image.new('RGB', (200, 200), (0, 0, 255))
thumbnail = io.BytesIO()
Image.new('RGB', (80, 80), (255, 0, 0)).save(thumbnail, 'JPEG')
oslo_lat, oslo_lon = 59.9139, 10.7522
exif = piexif.dump({
    '0th': {
        piexif.ImageIFD.Make: b'TestFiles',
        piexif.ImageIFD.Model: b'Camera 1',
        piexif.ImageIFD.Software: b'test_files',
        piexif.ImageIFD.Artist: b'Jane Doe',
        piexif.ImageIFD.Copyright: b'Unlicense',
        piexif.ImageIFD.DateTime: b'2013:06:24 12:00:00',
    },
    'Exif': {
        piexif.ExifIFD.DateTimeOriginal: b'2013:06:24 12:00:00',
        piexif.ExifIFD.BodySerialNumber: b'SN-0000-FAKE',
        piexif.ExifIFD.UserComment: b'ASCII\0\0\0fake camera, fake location',
    },
    'GPS': {
        piexif.GPSIFD.GPSLatitudeRef: b'N',
        piexif.GPSIFD.GPSLatitude: dms(oslo_lat),
        piexif.GPSIFD.GPSLongitudeRef: b'E',
        piexif.GPSIFD.GPSLongitude: dms(oslo_lon),
        piexif.GPSIFD.GPSAltitudeRef: 0,
        piexif.GPSIFD.GPSAltitude: (23, 1),
    },
    '1st': {piexif.ImageIFD.JPEGInterchangeFormat: 0, piexif.ImageIFD.JPEGInterchangeFormatLength: 0},
    'thumbnail': thumbnail.getvalue(),
})
blue.save(out / 'exif_gps_oslo_camera_serial.jpg', exif=exif, quality=90)
# Classic forensic tell: EXIF thumbnail (red) does not match the image (blue)
(out / 'exif_thumbnail_differs_from_image.jpg').write_bytes((out / 'exif_gps_oslo_camera_serial.jpg').read_bytes())
blue.save(out / 'exif_gps_oslo_camera_serial.jpg', exif=piexif.dump({**piexif.load(exif), 'thumbnail': None, '1st': {}}), quality=90)

xmp = (
    '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
    '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">'
    '<dc:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></dc:creator>'
    '<dc:description><rdf:Alt><rdf:li xml:lang="x-default">test_files XMP</rdf:li></rdf:Alt></dc:description>'
    '<xmp:CreatorTool>test_files</xmp:CreatorTool></rdf:Description></rdf:RDF></x:xmpmeta>'
)
blue.save(out / 'xmp_and_comment.jpg', xmp=xmp.encode(), comment=b'JPEG COM marker from test_files', quality=90)

info = PngInfo()
info.add_text('Title', 'test_files')
info.add_text('Author', 'Jane Doe')
info.add_itxt('Description', 'Blåbærsyltetøy 🦀', lang='no', tkey='Beskrivelse')
info.add_text('Comment', 'compressed zTXt chunk ' * 20, zip=True)
info.add_text('parameters', 'a blue square, studio lighting\nNegative prompt: red\nSteps: 20, Sampler: Euler a, CFG scale: 7, Seed: 17, Model: fake')
blue.save(out / 'png_text_chunks_and_generation_parameters.png', pnginfo=info)


def s15fixed16(value):
    return struct.pack('>i', round(value * 65536))


def tag_xyz(x, y, z):
    return b'XYZ \0\0\0\0' + s15fixed16(x) + s15fixed16(y) + s15fixed16(z)


def icc_profile(description, red, green, blue_xyz, gamma):
    curve = b'curv\0\0\0\0' + struct.pack('>IH', 1, round(gamma * 256)) + b'\0\0'
    text = b'desc\0\0\0\0' + struct.pack('>I', len(description) + 1) + description.encode() + b'\0' + b'\0' * 79
    tags = [
        (b'desc', text), (b'cprt', b'text\0\0\0\0Unlicense\0\0\0'), (b'wtpt', tag_xyz(0.9642, 1.0, 0.8249)),
        (b'rXYZ', tag_xyz(*red)), (b'gXYZ', tag_xyz(*green)), (b'bXYZ', tag_xyz(*blue_xyz)),
        (b'rTRC', curve), (b'gTRC', curve), (b'bTRC', curve),
    ]
    offset = 128 + 4 + 12 * len(tags)
    table, data = b'', b''
    for signature, body in tags:
        body += b'\0' * (-len(body) % 4)
        table += signature + struct.pack('>II', offset + len(data), len(body))
        data += body
    size = offset + len(data)
    header = struct.pack('>I4sI4s4s4s', size, b'none', 0x02100000, b'mntr', b'RGB ', b'XYZ ')
    header += struct.pack('>6H', 2013, 6, 24, 0, 0, 0) + b'acspAPPL' + b'\0' * 4 + b'none' + b'none' + b'\0' * 8 + struct.pack('>I', 0)
    header += tag_xyz(0.9642, 1.0, 0.8249)[8:] + b'none' + b'\0' * 44
    return header + struct.pack('>I', len(tags)) + table + data


# Display P3 primaries (D50-adapted) with gamma 2.2: pure red looks more saturated in colour-managed viewers
display_p3 = icc_profile('Display P3 (test_files)', (0.5151, 0.2412, -0.0011), (0.2919, 0.6922, 0.0419), (0.1572, 0.0666, 0.7841), 2.2)
srgb = icc_profile('sRGB-like (test_files)', (0.4361, 0.2225, 0.0139), (0.3851, 0.7169, 0.0971), (0.1431, 0.0606, 0.7141), 2.2)
red = Image.new('RGB', (200, 200), (255, 0, 0))
red.save(out / 'icc_display_p3_red.png', icc_profile=display_p3)
red.save(out / 'icc_display_p3_red.jpg', icc_profile=display_p3, quality=95)
red.save(out / 'icc_srgb_red.png', icc_profile=srgb)
red.save(out / 'icc_none_red.png')
