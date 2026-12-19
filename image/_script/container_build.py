#!/usr/bin/env python3
# Run: _script/container.sh image [python3 _script/container_build.py <step> ...]
# formats   type/: XCF (GIMP 3), KRA (Krita), JPEG XR, FLIF, animated JPEG XL, KTX2 check + BasisLZ KTX2; type/expected.json
# bitdepth  color/: 10/12-bit lossless JXL and AVIF from the sBIT ramps, YCbCr full vs limited range AVIF/HEIC
# cmyk      color/gamut/: patches in CMYK FOGRA39 (colord profile) as JPEG and TIFF
# hdr       hdr/: PQ and HLG patterns as PNG cICP, AVIF, JXL, HEIC; Ultra HDR gain-map JPEG; OpenEXR and Radiance ramps above 1.0
# motion    display/: motion and frame-skip patterns as MP4 at 60/120/144 Hz, APNG and WebP at 60 Hz
# exiftool  metadata/: exiftool view of the host-built metadata files
# Each step runs on its own; failures are listed at the end and the exit code is 1.
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import traceback
import zipfile
import zlib
from pathlib import Path

import numpy as np
from PIL import Image, ImageCms, ImageDraw, ImageFont

image_dir = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp())
for env_dir in ('HOME', 'XDG_RUNTIME_DIR'):
    Path(os.environ.get(env_dir, tmp / env_dir)).mkdir(mode=0o700, parents=True, exist_ok=True)


def run(*cmd, **kwargs):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True, errors='replace', **kwargs)


def first_line(*cmd):
    return run(*cmd).stdout.strip().splitlines()[0]


def merge_expected(path, update):
    expected = json.loads(path.read_text()) if path.exists() else {}
    for key, value in update.items():
        expected.setdefault(key, {}).update(value)
    path.write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')


def square_rgb():
    array = np.zeros((200, 200, 3), np.uint8)
    array[...] = (0, 0, 255)
    array[50:150, 50:150] = (255, 0, 0)
    return array


def mean_diff(a, b):
    return round(float(np.abs(np.asarray(a, np.float64) - np.asarray(b, np.float64)).mean()), 3)


def png16(path, rgb16, chunks=()):
    """16-bit RGB or grey (2-D array) PNG (Pillow cannot write 48-bit) with extra chunks before IDAT."""
    height, width = rgb16.shape[:2]
    colour_type = 2 if rgb16.ndim == 3 else 0
    raw = b''.join(b'\0' + row.astype('>u2').tobytes() for row in rgb16)

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    path.write_bytes(b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 16, colour_type, 0, 0, 0))
                     + b''.join(chunk(kind, data) for kind, data in chunks) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b''))


def read16(path):
    """16-bit samples via ImageMagick PPM (Pillow reads 48-bit PNG as 8-bit RGB); shape (h, w, 3)."""
    ppm = tmp / 'read16.ppm'
    run('magick', path, '-depth', '16', f'ppm:{ppm}')
    data = ppm.read_bytes()
    magic, width, height, maxval = data.split(maxsplit=4)[:4]
    assert magic == b'P6' and maxval == b'65535', (magic, maxval)
    header = len(b' '.join((magic, width, height, maxval))) + 1
    return np.frombuffer(data[header:], '>u2').reshape(int(height), int(width), 3).astype(np.uint32)


# --- formats ---

def formats():
    type_dir = image_dir / 'type'
    for name in ('blue_red_square_200x200.xcf', 'blue_red_square_200x200.kra', 'blue_red_square_200x200_lossless.jxr',
                 'blue_red_square_200x200.flif', 'red_green_blue_animated_200x200.jxl', 'blue_red_square_200x200_basis_lz.ktx2'):
        (type_dir / name).unlink(missing_ok=True)  # flif and others refuse to overwrite
    square = square_rgb()
    results = {}

    red = np.zeros((100, 100, 3), np.uint8)
    red[...] = (255, 0, 0)
    Image.new('RGB', (200, 200), (0, 0, 255)).save(tmp / 'blue.png')
    Image.fromarray(red).save(tmp / 'red.png')
    gimp = next(filter(None, map(shutil.which, ('gimp-console-3.0', 'gimp-console'))))
    xcf = type_dir / 'blue_red_square_200x200.xcf'
    create = (f"from gi.repository import Gimp, Gio\n"
              f"image = Gimp.file_load(Gimp.RunMode.NONINTERACTIVE, Gio.File.new_for_path('{tmp / 'blue.png'}'))\n"
              f"image.get_layers()[0].set_name('blue background')\n"
              f"layer = Gimp.file_load_layer(Gimp.RunMode.NONINTERACTIVE, image, Gio.File.new_for_path('{tmp / 'red.png'}'))\n"
              f"layer.set_name('red square')\n"
              f"image.insert_layer(layer, None, 0)\n"
              f"layer.set_offsets(50, 50)\n"
              f"Gimp.file_save(Gimp.RunMode.NONINTERACTIVE, image, Gio.File.new_for_path('{xcf}'), None)\n")
    run(gimp, '-i', '-d', '-f', '--quit', '--batch-interpreter', 'python-fu-eval', '-b', create)
    flatten = (f"from gi.repository import Gimp, Gio\n"
               f"image = Gimp.file_load(Gimp.RunMode.NONINTERACTIVE, Gio.File.new_for_path('{xcf}'))\n"
               f"print('layers', [l.get_name() for l in image.get_layers()])\n"
               f"image.flatten()\n"
               f"Gimp.file_save(Gimp.RunMode.NONINTERACTIVE, image, Gio.File.new_for_path('{tmp / 'xcf.png'}'), None)\n")
    reload = run(gimp, '-i', '-d', '-f', '--quit', '--batch-interpreter', 'python-fu-eval', '-b', flatten)
    with Image.open(tmp / 'xcf.png') as check:
        assert mean_diff(np.array(check.convert('RGB')), square) == 0
    magick = subprocess.run(['magick', 'identify', str(xcf)], capture_output=True, text=True)
    results[xcf.name] = {'GIMP': first_line(gimp, '--version'), 'file': first_line('file', '-b', xcf),
                         'GIMP reload': [line for line in reload.stdout.splitlines() if line.startswith('layers')][:1],
                         'ImageMagick': (magick.stdout.strip().replace(str(type_dir) + '/', '') or magick.stderr.strip().splitlines()[-1])[:160]}

    kra = type_dir / 'blue_red_square_200x200.kra'
    run('xvfb-run', '-a', 'krita', type_dir / 'blue_red_square_200x200.ora', '--export', '--export-filename', kra)  # Krita 5 forces xcb
    with zipfile.ZipFile(kra) as archive:
        names = archive.namelist()
        merged = np.array(Image.open(archive.open('mergedimage.png')).convert('RGB'))
        maindoc = archive.read('maindoc.xml').decode()
    assert mean_diff(merged, square) == 0
    results[kra.name] = {'Krita': first_line('xvfb-run', '-a', 'krita', '--version'), 'source': 'blue_red_square_200x200.ora',
                         'mergedimage.png equals the composite': True, 'layers in maindoc.xml': maindoc.count('<layer '),
                         'zip entries': len(names)}

    Image.fromarray(square).save(tmp / 'square.bmp')
    jxr = type_dir / 'blue_red_square_200x200_lossless.jxr'
    run('JxrEncApp', '-i', tmp / 'square.bmp', '-o', jxr, '-q', '1')
    run('JxrDecApp', '-i', jxr, '-o', tmp / 'jxr.bmp')
    with Image.open(tmp / 'jxr.bmp') as check:
        results[jxr.name] = {'JxrDecApp mean abs diff': mean_diff(np.array(check.convert('RGB')), square), 'file': first_line('file', '-b', jxr)}

    Image.fromarray(square).save(tmp / 'square.png')
    flif = type_dir / 'blue_red_square_200x200.flif'
    run('flif', '-e', tmp / 'square.png', flif)
    run('flif', '-d', flif, tmp / 'flif.png')
    with Image.open(tmp / 'flif.png') as check:
        results[flif.name] = {'flif -d mean abs diff': mean_diff(np.array(check.convert('RGB')), square), 'file': first_line('file', '-b', flif)}

    animated = type_dir / 'red_green_blue_animated_200x200.jxl'
    run('cjxl', type_dir / 'red_green_blue_animated_200x200.png', animated, '-d', '0')
    info = run('jxlinfo', animated).stdout
    results[animated.name] = {'source': 'red_green_blue_animated_200x200.png (APNG)',
                              'jxlinfo': [line.strip() for line in info.splitlines() if line.strip()][:6]}

    ktx2 = type_dir / 'blue_red_square_200x200_rgba8_srgb.ktx2'
    validate = subprocess.run(['ktx', 'validate', str(ktx2)], capture_output=True, text=True)
    run('ktx', 'extract', ktx2, tmp / 'ktx.png')
    with Image.open(tmp / 'ktx.png') as check:
        hand = {'ktx validate exit': validate.returncode, 'ktx validate': (validate.stdout + validate.stderr).strip()[:400],
                'ktx extract mean abs diff': mean_diff(np.array(check.convert('RGB')), square)}
    results[ktx2.name] = hand
    Image.fromarray(np.dstack([square, np.full((200, 200), 255, np.uint8)]), 'RGBA').save(tmp / 'square_rgba.png')
    basis = type_dir / 'blue_red_square_200x200_basis_lz.ktx2'
    run('ktx', 'create', '--format', 'R8G8B8A8_SRGB', '--assign-tf', 'srgb', '--encode', 'basis-lz', '--threads', '1',
        tmp / 'square_rgba.png', basis)
    validate = subprocess.run(['ktx', 'validate', str(basis)], capture_output=True, text=True)
    run('ktx', 'extract', '--transcode', 'rgba8', basis, tmp / 'basis.png')
    with Image.open(tmp / 'basis.png') as check:
        results[basis.name] = {'ktx validate exit': validate.returncode, 'ktx': first_line('ktx', '--version'),
                               'transcoded to rgba8, mean abs diff': mean_diff(np.array(check.convert('RGB')), square)}
    merge_expected(type_dir / 'expected.json', results)
    return results


# --- bit depth and YCbCr range ---

def bitdepth():
    color = image_dir / 'color'
    results = {}
    for bits, source in ((10, 'gradient_gray_10bit_sbit_1024x64.png'), (12, 'gradient_gray_12bit_sbit_4096x64.png')):
        top = (1 << bits) - 1
        levels = read16(color / source)[..., 1] >> (16 - bits)  # the sBIT files store v << (16 - bits)
        png16(tmp / 'scaled.png', np.round(levels * 65535 / top).astype(np.uint16))  # encoders rescale by top/65535
        stem = source.replace('_sbit', '').removesuffix('.png')
        jxl, avif = color / f'{stem}_lossless.jxl', color / f'{stem}_lossless.avif'
        run('cjxl', tmp / 'scaled.png', jxl, '-d', '0', '--override_bitdepth', bits)
        run('djxl', jxl, tmp / 'jxl.png', '--bits_per_sample', '16')
        run('avifenc', '-l', '-d', bits, tmp / 'scaled.png', avif)
        run('avifdec', '-d', '16', avif, tmp / 'avif.png')
        decoded = {name: np.round(read16(tmp / f'{name}.png')[..., 1] * top / 65535).astype(np.uint32) for name in ('jxl', 'avif')}
        results[jxl.name] = {'bits': bits, 'source': source, 'jxlinfo': first_line('jxlinfo', jxl),
                             'levels equal to source after djxl': bool((decoded['jxl'] == levels).all())}
        results[avif.name] = {'bits': bits, 'source': source,
                              'levels equal to source after avifdec': bool((decoded['avif'] == levels).all())}

    levels = [0, 16, 32, 64, 128, 192, 235, 255]
    pattern = np.zeros((128, 1024, 3), np.uint8)
    pattern[:64] = np.repeat(np.arange(256, dtype=np.uint8), 4)[None, :, None]
    for i, level in enumerate(levels):
        pattern[64:, i * 128:(i + 1) * 128] = level
    source = color / 'ycbcr_range_source_1024x128.png'
    Image.fromarray(pattern).save(source)
    for kind, flag in (('full', '1'), ('limited', '0')):
        avif = color / f'ycbcr_{kind}_range_1024x128.avif'
        heic = color / f'ycbcr_{kind}_range_1024x128.heic'
        run('avifenc', '-y', '444', '-q', '95', '-r', kind, source, avif)
        run('heif-enc', '-q', '95', '-p', 'chroma=444', '--matrix_coefficients', '1', '--full_range_flag', flag, source, '-o', heic)
        run('avifdec', avif, tmp / 'range_avif.png')
        run('heif-dec', heic, tmp / 'range_heic.png')
        for path, decoded in ((avif, 'range_avif.png'), (heic, 'range_heic.png')):
            array = np.array(Image.open(tmp / decoded).convert('RGB'))
            results[path.name] = {'range': kind, 'patch levels': levels,
                                  'decoded patch levels': [int(round(array[96, i * 128 + 64].mean())) for i in range(len(levels))]}
    results[source.name] = {'top 64 rows': 'ramp 0-255, 4 px per level', 'bottom 64 rows': f'patches {levels}, 128 px each'}
    merge_expected(color / 'expected.json', results)
    return results


# --- CMYK ---

def cmyk():
    gamut = image_dir / 'color' / 'gamut'
    profile_path = gamut / 'profiles' / 'FOGRA39L_coated.icc'
    shutil.copyfile('/usr/share/color/icc/colord/FOGRA39L_coated.icc', profile_path)
    fogra = ImageCms.getOpenProfile(str(profile_path))
    srgb = ImageCms.createProfile('sRGB')
    with Image.open(gamut / 'patches_untagged.png') as source:
        rgb = source.convert('RGB')
    to_cmyk = ImageCms.buildTransform(srgb, fogra, 'RGB', 'CMYK', ImageCms.Intent.RELATIVE_COLORIMETRIC)
    back = ImageCms.buildTransform(fogra, srgb, 'CMYK', 'RGB', ImageCms.Intent.RELATIVE_COLORIMETRIC)
    converted = ImageCms.applyTransform(rgb, to_cmyk)
    icc = fogra.tobytes()
    converted.save(gamut / 'patches_cmyk_fogra39.jpg', quality=95, icc_profile=icc)
    converted.save(gamut / 'patches_cmyk_fogra39.tif', compression='tiff_lzw', icc_profile=icc)
    centres = [(50 + 100 * i, rgb.height // 2) for i in range(rgb.width // 100)]
    names = list(json.loads((gamut / 'expected.json').read_text())['patches_srgb_icc_v4.png']['pixel values (columns, 100 px each)'])
    roundtrip = ImageCms.applyTransform(converted, back)
    results = {}
    for name in ('patches_cmyk_fogra39.jpg', 'patches_cmyk_fogra39.tif'):
        with Image.open(gamut / name) as check:
            magick = run('magick', gamut / name, '-format', '%[pixel:p{50,50}]', 'info:').stdout
            results[name] = {
                'profile': 'FOGRA39L_coated.icc (colord-data, ArgyllCMS-built from FOGRA39 data)', 'source': 'patches_untagged.png as sRGB',
                'intent': 'relative colorimetric', 'Pillow mode': check.mode,
                'CMYK per patch (Pillow)': {n: list(check.getpixel(c)) for n, c in zip(names, centres)},
                'ImageMagick first patch': magick.strip(),
                'back to sRGB (out of gamut clips)': {n: list(roundtrip.getpixel(c)) for n, c in zip(names, centres)}}
    merge_expected(gamut / 'expected.json', results)
    return results


# --- HDR ---

PQ_M1, PQ_M2, PQ_C1, PQ_C2, PQ_C3 = 2610 / 16384, 2523 / 4096 * 128, 3424 / 4096, 2413 / 4096 * 32, 2392 / 4096 * 32
HLG_A = 0.17883277
HLG_B, HLG_C = 1 - 4 * HLG_A, 0.5 - HLG_A * np.log(4 * HLG_A)
NIT_STEPS = [0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 50, 100, 203, 400, 1000, 2000, 4000, 10000]
CLIP_1000 = list(range(800, 1440, 40))
CLIP_4000 = list(range(3000, 6200, 200))


def pq(nits):
    y = np.clip(np.asarray(nits, np.float64) / 10000, 0, 1) ** PQ_M1
    return ((PQ_C1 + PQ_C2 * y) / (1 + PQ_C3 * y)) ** PQ_M2


def pq_to_nits(signal):
    e = np.asarray(signal, np.float64) ** (1 / PQ_M2)
    return 10000 * (np.maximum(e - PQ_C1, 0) / (PQ_C2 - PQ_C3 * e)) ** (1 / PQ_M1)


def hlg(nits, peak=1000):
    scene = np.clip(np.asarray(nits, np.float64) / peak, 0, 1) ** (1 / 1.2)  # inverse OOTF for grey, system gamma 1.2
    return np.where(scene <= 1 / 12, np.sqrt(3 * scene), HLG_A * np.log(np.maximum(12 * scene - HLG_B, 1e-12)) + HLG_C)


def hdr_pattern(width=1280, height=720):
    nits = np.zeros((height, width))
    band = height // 3
    for i, value in enumerate(NIT_STEPS):
        nits[:band, i * width // 16:(i + 1) * width // 16] = value
    ramp_pq = np.linspace(0, 1, width)
    nits[band:2 * band] = pq_to_nits(ramp_pq)[None, :]
    for i, value in enumerate(CLIP_1000 + CLIP_4000):
        nits[2 * band:, i * width // 32:(i + 1) * width // 32] = value
    return nits


def hdr():
    out = image_dir / 'hdr'
    out.mkdir(exist_ok=True)
    nits = hdr_pattern()
    height, width = nits.shape
    results = {}
    layout = {'size': [width, height], 'top third': f'{len(NIT_STEPS)} patches, nits {NIT_STEPS}',
              'middle third': 'ramp linear in PQ signal 0-1 (0-10000 nits)',
              'bottom third': f'clipping bars, nits {CLIP_1000} then {CLIP_4000}'}
    for name, signal, cicp, transfer, colour_space in (
            ('pq', pq(nits), (9, 16, 0, 1), 16, 'RGB_D65_202_Rel_PeQ'),
            ('hlg', hlg(nits), (9, 18, 0, 1), 18, 'RGB_D65_202_Rel_HLG')):
        code16 = np.round(np.repeat(signal[..., None], 3, axis=2) * 65535).astype(np.uint16)
        stem = f'hdr_{name}_nit_steps_ramp_clipping_{width}x{height}'
        png = out / f'{stem}_16bit_cicp.png'
        png16(png, code16, [(b'cICP', bytes(cicp))])
        avif, jxl, heic = out / f'{stem}_12bit.avif', out / f'{stem}.jxl', out / f'{stem}_10bit.heic'
        run('avifenc', '-d', '12', '-y', '444', '-q', '90', '-r', 'full', '--cicp', f'9/{transfer}/9', png, avif)
        run('cjxl', png, jxl, '-d', '1', '-x', f'color_space={colour_space}')
        run('heif-enc', '-b', '10', '-q', '90', '--colour_primaries', '9', '--transfer_characteristic', transfer,
            '--matrix_coefficients', '9', '--full_range_flag', '1', png, '-o', heic)
        run('avifdec', '-d', '16', avif, tmp / 'hdr_avif.png')
        grey = read16(tmp / 'hdr_avif.png')[..., 1]
        results[png.name] = {**layout, 'cICP': list(cicp), 'peak (HLG, nominal)': 1000 if name == 'hlg' else None}
        results[avif.name] = {'cicp': f'9/{transfer}/9', 'bits': 12,
                              'avifdec mean abs diff in 16-bit code': mean_diff(grey, code16[..., 1])}
        results[jxl.name] = {'color_space': colour_space, 'jxlinfo': [line.strip() for line in run('jxlinfo', jxl).stdout.splitlines()][:4]}
        results[heic.name] = {'nclx': f'9/{transfer}/9 full range', 'bits': 10,
                              'heif-info': [line.strip() for line in run('heif-info', heic).stdout.splitlines() if 'colo' in line.lower()][:6]}

    # Ultra HDR: HDR intent PQ (no label), SDR intent clipped at 203 nits with an "SDR BASE" label that the gain map removes again
    signal = pq(nits)
    code10 = np.round(signal * 1023).astype(np.uint32)
    (tmp / 'hdr.raw').write_bytes((code10 | code10 << 10 | code10 << 20 | np.uint32(3) << 30).astype('<u4').tobytes())
    linear = np.clip(nits / 203, 0, 1)
    sdr_grey = np.round(255 * np.where(linear <= 0.0031308, 12.92 * linear, 1.055 * linear ** (1 / 2.4) - 0.055)).astype(np.uint8)
    sdr = Image.fromarray(np.repeat(sdr_grey[..., None], 3, axis=2))
    draw = ImageDraw.Draw(sdr)
    label_box = (40, 280, 640, 440)
    draw.rectangle(label_box, fill=(255, 140, 0))
    draw.text(((label_box[0] + label_box[2]) / 2, (label_box[1] + label_box[3]) / 2), 'SDR BASE', font=ImageFont.load_default(96),
              fill=(0, 0, 0), anchor='mm')
    sdr_array = np.array(sdr)
    (tmp / 'sdr.raw').write_bytes(np.dstack([sdr_array, np.full((height, width), 255, np.uint8)]).tobytes())
    uhdr = out / f'ultra_hdr_gain_map_pq_sdr_base_labelled_{width}x{height}.jpg'
    run('ultrahdr_app', '-m', '0', '-p', tmp / 'hdr.raw', '-y', tmp / 'sdr.raw', '-a', '5', '-b', '3', '-C', '2', '-c', '0', '-t', '2',
        '-R', '1', '-w', width, '-h', height, '-q', '95', '-z', uhdr)
    run('ultrahdr_app', '-m', '1', '-j', uhdr, '-o', '2', '-O', '5', '-z', tmp / 'uhdr_dec.raw')
    packed = np.frombuffer((tmp / 'uhdr_dec.raw').read_bytes(), '<u4').reshape(height, width)
    decoded_g = (packed >> 10) & 1023
    top, left, bottom, right = label_box[1], label_box[0], label_box[3], label_box[2]
    with Image.open(uhdr) as base:
        base_array = np.array(base.convert('RGB'))
    tags = run('exiftool', '-s', '-G1', '-a', '-ee', '-MPImageType', '-UniformResourceName', '-XMP-hdrgm:all', '-Comment', uhdr).stdout
    results[uhdr.name] = {
        **layout, 'HDR intent': 'PQ, BT.2100, 10-bit', 'SDR intent': 'sRGB, clipped at 203 nits, orange "SDR BASE" label at '
        f'{list(label_box)} (left, top, right, bottom)',
        'SDR base vs SDR intent, mean abs diff': mean_diff(base_array, sdr_array),
        'HDR decode (PQ 10-bit) vs HDR intent, mean abs diff outside label': mean_diff(
            np.delete(decoded_g[top:bottom], np.s_[left:right], axis=1), np.delete(code10[top:bottom], np.s_[left:right], axis=1)),
        'HDR decode vs HDR intent, mean abs diff inside label': mean_diff(decoded_g[top:bottom, left:right], code10[top:bottom, left:right]),
        'ISO 21496-1 metadata (APP2 URN)': 'urn:iso:std:iso:ts:21496:-1' in tags,
        'exiftool': [line.strip() for line in tags.splitlines() if line.strip() and 'UniformResourceName' not in line][:12]}

    ramp = np.repeat(np.repeat(np.linspace(0, 16, 1024, dtype=np.float32)[None, :, None], 64, axis=0), 3, axis=2)
    (tmp / 'ramp.pfm').write_bytes(b'PF\n1024 64\n-1.0\n' + np.ascontiguousarray(ramp[::-1]).astype('<f4').tobytes())
    for name, extra in (('hdr_linear_ramp_0_to_16_half_float_1024x64.exr', ['-d', 'half', '--compression', 'zip']),
                        ('hdr_linear_ramp_0_to_16_1024x64.hdr', [])):
        run('oiiotool', tmp / 'ramp.pfm', *extra, '-o', out / name)
        stats = run('oiiotool', '--stats', out / name).stdout
        results[name] = {'linear values': '0 at the left to 16.0 at the right, R=G=B',
                         'oiiotool --stats': [line.strip() for line in stats.splitlines() if line.strip().startswith(('Stats Min', 'Stats Max'))]}
    merge_expected(out / 'expected.json', results)
    return results


# --- motion ---

def motion_frames(fps, width=1280, height=720, seconds=2, speed=960):
    font = ImageFont.load_default(28)
    columns, cell = 24, (width - 80) // 24
    for i in range(fps * seconds):
        frame = Image.new('RGB', (width, height), (48, 48, 48))
        draw = ImageDraw.Draw(frame)
        x = round(i * speed / fps) % width
        draw.rectangle((x, 60, x + 31, 359), fill=(255, 255, 255))
        for tick in range(0, width, 40):
            draw.line((tick, 362, tick, 376), fill=(160, 160, 160))
        for n in range(fps):
            cx, cy = 40 + (n % columns) * cell, 400 + (n // columns) * 40
            draw.rectangle((cx, cy, cx + cell - 4, cy + 32), fill=(255, 255, 0) if n == i % fps else (70, 70, 70))
        draw.text((40, 20), f'{fps} Hz  frame {i % fps:3d}/{fps}  bar {speed} px/s', font=font, fill=(255, 255, 255))
        yield frame


def apng_exact_delay(path, numerator, denominator):
    data = bytearray(path.read_bytes())
    i = 8
    while i < len(data):
        length, kind = struct.unpack('>I4s', data[i:i + 8])
        if kind == b'fcTL':
            data[i + 8 + 20:i + 8 + 24] = struct.pack('>HH', numerator, denominator)
            data[i + 8 + length:i + 12 + length] = struct.pack('>I', zlib.crc32(data[i + 4:i + 8 + length]))
        i += 12 + length
    path.write_bytes(bytes(data))


def motion():
    out = image_dir / 'display'
    results = {}
    for fps in (60, 120, 144):
        path = out / f'motion_frame_skip_{fps}hz_1280x720.mp4'
        encoder = subprocess.Popen(['ffmpeg', '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', '1280x720', '-r', str(fps),
                                    '-i', '-', '-c:v', 'libx264', '-preset', 'slow', '-crf', '14', '-tune', 'animation', '-pix_fmt', 'yuv420p',
                                    '-threads', '1', '-fflags', '+bitexact', '-flags:v', '+bitexact', '-map_metadata', '-1', str(path)],
                                   stdin=subprocess.PIPE)
        for frame in motion_frames(fps):
            encoder.stdin.write(frame.tobytes())
        encoder.stdin.close()
        if encoder.wait():
            raise subprocess.CalledProcessError(encoder.returncode, 'ffmpeg')
        probe = run('ffprobe', '-v', 'error', '-select_streams', 'v', '-count_frames', '-show_entries', 'stream=r_frame_rate,nb_read_frames',
                    '-of', 'csv=p=0', path).stdout.strip()
        results[path.name] = {'ffprobe r_frame_rate,frames': probe}
    frames = list(motion_frames(60))
    apng = out / 'motion_frame_skip_60hz_1280x720.png'
    frames[0].save(apng, save_all=True, append_images=frames[1:], duration=17, loop=0, optimize=False)
    apng_exact_delay(apng, 1, 60)
    frames[0].save(out / 'motion_frame_skip_60hz_1280x720.webp', save_all=True, append_images=frames[1:], duration=17, loop=0, lossless=True)
    layout = {'bar': '32 px white bar moving 960 px/s (16 px/frame at 60 Hz, 8 at 120, 6.67 at 144) over a 40 px ruler',
              'frame cells': 'one cell per frame of a second; the current one is yellow. A photo with a long exposure shows a contiguous run; '
                             'a gap or a double-bright cell is a skipped or repeated frame',
              'duration': '2 s, loops'}
    for name in results:
        results[name].update(layout)
    results[apng.name] = {**layout, 'fcTL delay': '1/60 s exactly', 'frames': len(frames)}
    results['motion_frame_skip_60hz_1280x720.webp'] = {**layout, 'delay': '17 ms (WebP has integer ms delays)', 'frames': len(frames),
                                                      'note': 'browsers clamp short delays; only the MP4s test refresh rates reliably'}
    merge_expected(out / 'expected.json', results)
    return {k: v.get('ffprobe r_frame_rate,frames', v.get('frames')) for k, v in results.items()}


# --- exiftool ---

def exiftool():
    metadata = image_dir / 'metadata'
    files = sorted(p for p in [*metadata.glob('per_container/*'), *metadata.glob('c2pa/*.jpg'), *metadata.glob('c2pa/*.png'),
                               *metadata.glob('xmp_1mib_*'), *metadata.glob('motion_photo_*')])
    tags = ['-GPSPosition', '-Make', '-SerialNumber', '-MakerNoteUnknownText', '-MakerNoteUnknown', '-XMP-photoshop:City', '-IPTC:City',
            '-HasExtendedXMP', '-MotionPhoto', '-JUMBF:all', '-Warning']
    data = json.loads(run('exiftool', '-j', '-G1', '-n', *tags, *files).stdout)
    version = first_line('exiftool', '-ver')
    results = {}
    for entry in data:
        name = str(Path(entry.pop('SourceFile')).relative_to(metadata))
        results[name] = {f'exiftool {version}': {k: (v if not isinstance(v, str) or len(v) < 80 else v[:80] + '...') for k, v in entry.items()}}
    merge_expected(metadata / 'expected.json', results)
    return {k: len(v[f'exiftool {version}']) for k, v in results.items()}


STEPS = {'formats': formats, 'bitdepth': bitdepth, 'cmyk': cmyk, 'hdr': hdr, 'motion': motion, 'exiftool': exiftool}

if __name__ == '__main__':
    failed = []
    for name in sys.argv[1:] or STEPS:
        print(f'== {name}', flush=True)
        try:
            print(json.dumps(STEPS[name](), indent=1, ensure_ascii=False, default=str)[:3000], flush=True)
        except subprocess.CalledProcessError as error:
            failed.append(name)
            print(f'FAILED {name}: exit {error.returncode}: {error.cmd}\n{(error.stderr or "")[-2500:]}\n{(error.stdout or "")[-800:]}', flush=True)
        except (AssertionError, FileNotFoundError, KeyError, StopIteration) as error:
            failed.append(name)
            print(f'FAILED {name}: {type(error).__name__}: {error}\n{traceback.format_exc()[-1500:]}', flush=True)
    shutil.rmtree(tmp)
    if failed:
        print('failed steps:', ' '.join(failed))
        sys.exit(1)
