#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy", "colour-science"]
# ///
# image/color/gamut/: RGB cube slices, all 16.7 M colours, CIE xy and u'v' diagrams with gamut triangles, the same
# saturated patches tagged with hand-built ICC profiles (sRGB, Display P3, Rec.2020, Adobe RGB, ProPhoto; v4 and v2; grey;
# broken), a Display P3 image whose logo clips away in sRGB, saturation sweeps, skin tone ramp, ColorChecker in P3 and
# Rec.2020, chroma subsampling (1-px coloured text, JPEG/WebP/AVIF 4:4:4 vs 4:2:0).
# Every profile is checked with LittleCMS (Pillow ImageCms) against colour-science; sRGB renderings in expected.json.
import hashlib
import io
import json
import struct
import warnings
from pathlib import Path

import numpy as np
from PIL import Image, ImageCms, ImageDraw, ImageFont

warnings.filterwarnings('ignore', module='colour')
import colour  # noqa: E402

out = Path(__file__).resolve().parent.parent / 'gamut'
D50 = np.array([0.9642, 1.0, 0.8249])
DATE = (2013, 6, 24, 0, 0, 0)
expected = {}

# name -> (colour-science colourspace, v4 curve as ICC parametric (type, params), v2 curve as gamma or None for a table)
SRGB_CURVE = (3, [2.4, 1 / 1.055, 0.055 / 1.055, 1 / 12.92, 0.04045])
SPACES = {
    'srgb': ('sRGB', SRGB_CURVE),
    'display_p3': ('Display P3', SRGB_CURVE),
    'rec2020': ('ITU-R BT.2020', (3, [1 / 0.45, 1 / 1.099, 0.099 / 1.099, 1 / 4.5, 0.081])),
    'adobe_rgb': ('Adobe RGB (1998)', (0, [563 / 256])),
    'prophoto': ('ProPhoto RGB', (0, [1.8])),
}


# ---- ICC writing (ICC.1:2010 v4.3 and ICC.1:2001 v2.4), matrix/TRC display profiles
def s15(value):
    return struct.pack('>i', round(value * 65536))


def xyz_tag(xyz):
    return b'XYZ \0\0\0\0' + b''.join(s15(v) for v in xyz)


def text_v2(text):
    return b'text\0\0\0\0' + text.encode() + b'\0'


def desc_v2(text):
    ascii_text = text.encode() + b'\0'
    return b'desc\0\0\0\0' + struct.pack('>I', len(ascii_text)) + ascii_text + b'\0' * 8 + b'\0' * 3 + b'\0' * 67


def mluc(text):
    utf16 = text.encode('utf-16-be')
    return b'mluc\0\0\0\0' + struct.pack('>II', 1, 12) + b'enUS' + struct.pack('>II', len(utf16), 28) + utf16


def para(function, params):
    return b'para\0\0\0\0' + struct.pack('>HH', function, 0) + b''.join(s15(p) for p in params)


def curv_gamma(gamma):
    return b'curv\0\0\0\0' + struct.pack('>IH', 1, round(gamma * 256))


def curv_table(function, params, size=1024):
    x = np.linspace(0, 1, size)
    y = decode(function, params, x)
    return b'curv\0\0\0\0' + struct.pack('>I', size) + b''.join(struct.pack('>H', round(v * 65535)) for v in y)


def decode(function, params, x):
    if function == 0:
        return np.power(x, params[0])
    g, a, b, c, d = params
    return np.where(x >= d, np.power(a * x + b, g), c * x)


def profile(tags, version, space='RGB ', profile_class=b'mntr'):
    """tags: list of (signature, data); returns ICC bytes with v4 profile ID."""
    count = len(tags)
    offset = 128 + 4 + 12 * count
    table, data = b'', b''
    shared = {}
    for signature, body in tags:
        if body not in shared:  # identical TRCs share one data block, as real profiles do
            shared[body] = offset + len(data)
            data += body + b'\0' * (-len(body) % 4)
        table += signature.encode() + struct.pack('>II', shared[body], len(body))
    size = 128 + 4 + len(table) + len(data)
    header = struct.pack('>I', size) + b'\0\0\0\0' + struct.pack('>I', 0x04300000 if version == 4 else 0x02400000)
    header += profile_class + space.encode() + b'XYZ ' + struct.pack('>6H', *DATE) + b'acsp' + b'\0' * 24
    header += struct.pack('>I', 0) + b''.join(s15(v) for v in D50) + b'\0' * 4 + b'\0' * 16 + b'\0' * 28
    assert len(header) == 128
    icc = bytearray(header + struct.pack('>I', count) + table + data)
    if version == 4:  # profile ID: MD5 with flags, rendering intent and ID zeroed
        digest_input = bytearray(icc)
        digest_input[44:48] = digest_input[64:68] = b'\0' * 4
        digest_input[84:100] = b'\0' * 16
        icc[84:100] = hashlib.md5(digest_input).digest()
    return bytes(icc)


def rgb_profile(name, version):
    space = colour.RGB_COLOURSPACES[SPACES[name][0]]
    white = colour.xy_to_XYZ(space.whitepoint)
    bradford = colour.adaptation.matrix_chromatic_adaptation_VonKries(white, D50, transform='Bradford')
    matrix = bradford @ space.matrix_RGB_to_XYZ
    function, params = SPACES[name][1]
    if version == 4:
        trc = para(function, params)
        meta = [('desc', mluc(f'test_files {space.name} v4')), ('cprt', mluc('No copyright, test_files'))]
        extra = [('chad', b'sf32\0\0\0\0' + b''.join(s15(v) for v in bradford.flatten()))]
    else:
        trc = curv_gamma(params[0]) if function == 0 else curv_table(function, params)
        meta = [('desc', desc_v2(f'test_files {space.name} v2')), ('cprt', text_v2('No copyright, test_files'))]
        extra = []
    tags = meta + [('wtpt', xyz_tag(D50))] + extra + [('rXYZ', xyz_tag(matrix[:, 0])), ('gXYZ', xyz_tag(matrix[:, 1])), ('bXYZ', xyz_tag(matrix[:, 2])),
                                                       ('rTRC', trc), ('gTRC', trc), ('bTRC', trc)]
    return profile(tags, version)


def grey_profile():
    return profile([('desc', mluc('test_files grey gamma 2.2 v4')), ('cprt', mluc('No copyright, test_files')), ('wtpt', xyz_tag(D50)),
                    ('kTRC', para(0, [2.2]))], 4, space='GRAY')


def broken_profile():
    icc = bytearray(rgb_profile('srgb', 4))
    count, = struct.unpack('>I', icc[128:132])
    for i in range(count):
        entry = 132 + 12 * i
        if icc[entry:entry + 4] == b'rXYZ':
            icc[entry + 4:entry + 8] = struct.pack('>I', len(icc) + 4096)  # rXYZ points past the end
    return bytes(icc)


SRGB_ICC = rgb_profile('srgb', 4)
TO_SRGB = ImageCms.ImageCmsProfile(io.BytesIO(SRGB_ICC))


def lcms_to_srgb(pixels, icc, mode='RGB'):
    source = ImageCms.ImageCmsProfile(io.BytesIO(icc))
    transform = ImageCms.buildTransform(source, TO_SRGB, mode, 'RGB', renderingIntent=ImageCms.Intent.RELATIVE_COLORIMETRIC)
    array = np.asarray(pixels, dtype=np.uint8)
    image = Image.fromarray(array.reshape(1, -1) if mode == 'L' else array.reshape(1, -1, 3))
    return np.array(ImageCms.applyTransform(image, transform)).reshape(-1, 3)


def reference_to_srgb(pixels, name):
    function, params = SPACES[name][1]
    linear = decode(function, params, np.asarray(pixels) / 255)
    srgb_linear = colour.RGB_to_RGB(linear, colour.RGB_COLOURSPACES[SPACES[name][0]], colour.RGB_COLOURSPACES['sRGB'],
                                    chromatic_adaptation_transform='Bradford')
    return np.round(colour.cctf_encoding(np.clip(srgb_linear, 0, 1)) * 255).astype(int)


PATCHES = {'red': (255, 0, 0), 'green': (0, 255, 0), 'blue': (0, 0, 255), 'cyan': (0, 255, 255), 'magenta': (255, 0, 255), 'yellow': (255, 255, 0),
           'red 75 %': (191, 0, 0), 'green 75 %': (0, 191, 0), 'blue 75 %': (0, 0, 191), 'grey 50 %': (128, 128, 128), 'white': (255, 255, 255)}


def tagged_patches():
    values = np.array(list(PATCHES.values()))
    image = np.zeros((100, 100 * len(values), 3), dtype=np.uint8)
    for i, rgb in enumerate(values):
        image[:, i * 100:(i + 1) * 100] = rgb
    (out / 'profiles').mkdir(exist_ok=True)
    for name in SPACES:
        for version in (4, 2):
            icc = rgb_profile(name, version)
            (out / 'profiles' / f'{name}_v{version}.icc').write_bytes(icc)
            lcms = lcms_to_srgb(values, icc)
            reference = reference_to_srgb(values, name)
            worst = int(np.abs(lcms - reference).max())
            assert worst <= 2, (name, version, lcms.tolist(), reference.tolist())
            file = f'patches_{name}_icc_v{version}.png'
            Image.fromarray(image).save(out / file, icc_profile=icc, optimize=True)
            expected[file] = {'pixel values (columns, 100 px each)': {k: list(v) for k, v in PATCHES.items()},
                              'sRGB rendering (LittleCMS, relative colorimetric, clipped)': {k: v for k, v in zip(PATCHES, lcms.tolist())},
                              'max difference LittleCMS vs colour-science': worst}
        Image.fromarray(image).save(out / f'patches_{name}_icc_v4.jpg', icc_profile=rgb_profile(name, 4), quality=95, subsampling=0)
        expected[f'patches_{name}_icc_v4.jpg'] = {'same as': f'patches_{name}_icc_v4.png', 'note': 'JPEG 4:4:4 q95, ICC in APP2'}
    Image.fromarray(image).save(out / 'patches_untagged.png', optimize=True)
    expected['patches_untagged.png'] = {'note': 'no profile: viewers assume sRGB'}

    grey = grey_profile()
    (out / 'profiles' / 'grey_gamma_2.2_v4.icc').write_bytes(grey)
    ramp = np.tile(np.arange(256, dtype=np.uint8), (64, 1))
    Image.fromarray(ramp).save(out / 'grey_ramp_icc_grey_gamma_2.2.png', icc_profile=grey, optimize=True)
    rendered = lcms_to_srgb(ramp[0], grey, mode='L')
    expected['grey_ramp_icc_grey_gamma_2.2.png'] = {'profile': 'GRAY, kTRC gamma 2.2', 'sRGB rendering of levels 0, 64, 128, 192, 255':
                                                    [rendered[i].tolist() for i in (0, 64, 128, 192, 255)]}

    broken = broken_profile()
    (out / 'profiles' / 'broken_rxyz_offset_past_end.icc').write_bytes(broken)
    Image.fromarray(image).save(out / 'patches_icc_broken.png', icc_profile=broken, optimize=True)
    try:
        lcms_to_srgb(values, broken)
        result = 'accepted'
    except ImageCms.PyCMSError as error:
        result = f'PyCMSError: {error}'
    expected['patches_icc_broken.png'] = {'profile': 'sRGB v4 with the rXYZ tag offset past the end of the profile', f'Pillow {Image.__version__} ImageCms': result}


def p3_logo():
    size = 400
    image = np.zeros((size, size, 3), dtype=np.uint8)
    image[...] = (255, 0, 0)
    y, x = np.mgrid[0:size, 0:size]
    logo = (np.hypot(x - 200, y - 200) < 130) & ~(np.hypot(x - 200, y - 200) < 80) | ((np.abs(x - 200) < 20) & (np.abs(y - 200) < 150))
    image[logo] = (236, 0, 0)
    icc = rgb_profile('display_p3', 4)
    Image.fromarray(image).save(out / 'display_p3_logo_clips_away_in_srgb.png', icc_profile=icc, optimize=True)
    rendered = lcms_to_srgb(np.array([(255, 0, 0), (236, 0, 0)]), icc)
    assert rendered[0].tolist() == rendered[1].tolist(), rendered
    expected['display_p3_logo_clips_away_in_srgb.png'] = {
        'background P3': [255, 0, 0], 'logo P3': [236, 0, 0], 'sRGB rendering of both': rendered[0].tolist(),
        'reading': 'logo visible on a P3 display with colour management; gone on sRGB displays (both clip to the same red)'}


def cube_and_all_colours():
    slices = np.zeros((1024, 1024, 3), dtype=np.uint8)
    g, b = np.mgrid[0:256, 0:256]
    for i in range(16):
        r = i * 17
        row, column = divmod(i, 4)
        slices[row * 256:(row + 1) * 256, column * 256:(column + 1) * 256] = np.dstack([np.full_like(g, r), g, b])
    Image.fromarray(slices).save(out / 'rgb_cube_16_slices_1024.png', optimize=True)
    expected['rgb_cube_16_slices_1024.png'] = {'tiles': '4x4 of 256x256, red = 17 * tile index (row-major)', 'within a tile': 'x = blue, y = green'}

    y, x = np.mgrid[0:4096, 0:4096]
    all_colours = np.dstack([(y // 256) * 16 + x // 256, y % 256, x % 256]).astype(np.uint8)
    Image.fromarray(all_colours).save(out / 'all_16777216_colours_4096.png', optimize=True)
    assert len(np.unique(all_colours.reshape(-1, 3).view(np.dtype((np.void, 3))))) == 1 << 24
    expected['all_16777216_colours_4096.png'] = {'mapping': 'R = (y // 256) * 16 + x // 256, G = y % 256, B = x % 256', 'unique colours': 1 << 24}


def chromaticity_diagrams():
    cmfs = colour.MSDS_CMFS['CIE 1931 2 Degree Standard Observer'].copy().trim(colour.SpectralShape(380, 700, 1))
    locus_xy = colour.XYZ_to_xy(cmfs.values)
    for name, convert, scale_box in (('cie_1931_xy', lambda xy: xy, (0.8, 0.9)), ('cie_1976_uv', colour.xy_to_Luv_uv, (0.65, 0.6))):
        size, margin = 800, 40
        sx, sy = (size - 2 * margin) / scale_box[0], (size - 2 * margin) / scale_box[1]

        def to_px(points):
            points = np.atleast_2d(points)
            return [(margin + p[0] * sx, size - margin - p[1] * sy) for p in points]

        # fill: chromaticity at full luminance clipped into sRGB (illustrative, not colorimetric)
        yy, xx = np.mgrid[0:size, 0:size]
        coords = np.dstack([(xx - margin) / sx, (size - margin - yy) / sy])
        xy = coords if name == 'cie_1931_xy' else colour.Luv_uv_to_xy(coords)
        with np.errstate(divide='ignore', invalid='ignore'):
            XYZ = colour.xy_to_XYZ(xy)
            rgb = colour.XYZ_to_RGB(XYZ, 'sRGB')
            rgb = np.clip(rgb / np.max(rgb, axis=-1, keepdims=True), 0, 1)
        fill = np.nan_to_num(colour.cctf_encoding(rgb) * 255).astype(np.uint8)
        mask = Image.new('L', (size, size), 0)
        ImageDraw.Draw(mask).polygon(to_px(convert(locus_xy)), fill=255)
        image = Image.composite(Image.fromarray(fill), Image.new('RGB', (size, size), (32, 32, 32)), mask)
        draw = ImageDraw.Draw(image)
        draw.polygon(to_px(convert(locus_xy)), outline=(255, 255, 255))
        triangles = {}
        for label, space_name, colour_rgb in (('sRGB', 'sRGB', (255, 64, 160)), ('Display P3', 'Display P3', (255, 255, 255)),
                                              ('Rec.2020', 'ITU-R BT.2020', (255, 255, 0)), ('Adobe RGB', 'Adobe RGB (1998)', (0, 255, 255))):
            primaries = colour.RGB_COLOURSPACES[space_name].primaries
            points = to_px(convert(primaries))
            draw.polygon(points, outline=colour_rgb, width=2)
            triangles[label] = np.round(convert(primaries), 4).tolist()
        font = ImageFont.load_default(16)
        for i, (label, colour_rgb) in enumerate((('sRGB', (255, 64, 160)), ('Display P3', (255, 255, 255)), ('Rec.2020', (255, 255, 0)), ('Adobe RGB', (0, 255, 255)))):
            draw.text((size - 200, 40 + i * 24), label, font=font, fill=colour_rgb)
        image.save(out / f'{name}_gamut_triangles_800.png', optimize=True)
        expected[f'{name}_gamut_triangles_800.png'] = {'primaries (R, G, B)': triangles, 'axes': f'0..{scale_box[0]} x 0..{scale_box[1]}, margin {margin} px',
                                                       'fill': 'illustrative: each chromaticity normalised into sRGB'}


def sweeps_and_skin():
    rows = []
    hues = [0, 30, 60, 120, 180, 240, 300]
    for hue in hues:
        lch = np.stack([np.full(512, 60.0), np.linspace(0, 100, 512), np.full(512, float(hue))], axis=-1)
        srgb = colour.XYZ_to_sRGB(colour.Lab_to_XYZ(colour.LCHab_to_Lab(lch)))
        rows.append(np.repeat((np.clip(srgb, 0, 1) * 255).round().astype(np.uint8)[None], 48, axis=0))
    Image.fromarray(np.vstack(rows)).save(out / 'saturation_sweeps_lch_512x336.png', optimize=True)
    expected['saturation_sweeps_lch_512x336.png'] = {'rows (48 px)': [f'LCh hue {h} deg' for h in hues], 'columns': 'chroma 0..100 at L 60, clipped to sRGB'}

    steps = 10
    lightness = np.linspace(25, 85, steps)
    skin = colour.XYZ_to_sRGB(colour.Lab_to_XYZ(colour.LCHab_to_Lab(np.stack([lightness, np.full(steps, 22.0), np.full(steps, 55.0)], axis=-1))))
    swatches = (np.clip(skin, 0, 1) * 255).round().astype(np.uint8)
    Image.fromarray(np.repeat(np.repeat(swatches[None], 80, axis=0), 80, axis=1)).save(out / 'skin_tone_ramp_10_800x80.png', optimize=True)
    expected['skin_tone_ramp_10_800x80.png'] = {'LCh': 'L 25..85, C 22, h 55 deg (original ramp, not a published scale)', 'sRGB': swatches.tolist()}


def colorchecker_wide():
    checker = colour.CCS_COLOURCHECKERS['ColorChecker24 - After November 2014']
    names = list(checker.data)
    XYZ = colour.xyY_to_XYZ(np.array(list(checker.data.values())))
    for name, space_name in (('display_p3', 'Display P3'), ('rec2020', 'ITU-R BT.2020')):
        rgb = colour.XYZ_to_RGB(XYZ, space_name, illuminant=checker.illuminant, chromatic_adaptation_transform='Bradford', apply_cctf_encoding=False)
        encoded = colour.cctf_encoding(np.clip(rgb, 0, 1)) if name == 'display_p3' else colour.models.oetf_BT2020(np.clip(rgb, 0, 1))
        values = (encoded * 255).round().astype(np.uint8)
        image = np.zeros((4 * 70 + 10, 6 * 70 + 10, 3), dtype=np.uint8)
        for i, value in enumerate(values):
            row, column = divmod(i, 6)
            image[10 + row * 70:70 + row * 70, 10 + column * 70:70 + column * 70] = value
        Image.fromarray(image).save(out / f'colorchecker_24_{name}.png', icc_profile=rgb_profile(name, 4), optimize=True)
        expected[f'colorchecker_24_{name}.png'] = {'source': 'colour-science ColorChecker24 - After November 2014 (D50 xyY), Bradford',
                                                   'patches (row-major, 60 px, 70 px pitch, 10 px margin)': dict(zip(names, values.tolist()))}


def chroma_subsampling():
    width, height = 480, 160
    image = Image.new('RGB', (width, height), (0, 0, 160))
    draw = ImageDraw.Draw(image)
    font = ImageFont.load_default(11)
    for i, colour_rgb in enumerate(((255, 0, 0), (0, 255, 0), (255, 255, 0), (255, 0, 255))):
        draw.text((10, 10 + i * 36), 'chroma 4:2:0 smears 1-px coloured text; 4:4:4 keeps it', font=font, fill=colour_rgb)
    for x in range(0, width, 2):
        draw.point((x, height - 6), fill=(255, 0, 0))
    image.save(out / 'chroma_test_source.png', optimize=True)
    source = np.array(image).astype(int)
    variants = {}
    for name, kwargs in (('jpeg_444.jpg', {'format': 'JPEG', 'quality': 95, 'subsampling': 0}), ('jpeg_420.jpg', {'format': 'JPEG', 'quality': 95, 'subsampling': 2}),
                         ('webp_lossy_420.webp', {'format': 'WEBP', 'quality': 95}), ('webp_lossless.webp', {'format': 'WEBP', 'lossless': True}),
                         ('avif_444.avif', {'format': 'AVIF', 'quality': 90, 'subsampling': '4:4:4'}), ('avif_420.avif', {'format': 'AVIF', 'quality': 90, 'subsampling': '4:2:0'})):
        image.save(out / f'chroma_test_{name}', **kwargs)
        decoded = np.array(Image.open(out / f'chroma_test_{name}').convert('RGB')).astype(int)
        variants[f'chroma_test_{name}'] = round(float(np.abs(decoded - source).mean()), 2)
    expected['chroma_test_source.png'] = {'mean abs error after encoding (lower = sharper colour)': variants}


if __name__ == '__main__':
    out.mkdir(parents=True, exist_ok=True)
    for step in (tagged_patches, p3_logo, cube_and_all_colours, chromaticity_diagrams, sweeps_and_skin, colorchecker_wide, chroma_subsampling):
        step()
        print(step.__name__)
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
