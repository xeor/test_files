#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy"]
# ///
# Test charts: SMPTE colour bars, grey ramps (8 and 16 bit), step wedge, hue sweep, gamma check, ColorChecker 24 (sRGB);
# grey and tone charts (near-black/white steps, PLUGE, 10/12/16-bit ramps, dither, gamma per channel, linear vs sRGB,
# 18 % grey, Zone System) with values in expected.json.
import colorsys
import io
import json
import struct
import zlib
from pathlib import Path

import numpy as np
from PIL import Image

out = Path(__file__).resolve().parent.parent

# SMPTE ECR 1-1978 (75 % bars, castellations, -I / white / +Q / PLUGE), 8-bit full-range RGB
width, height = 700, 480
bars = [(191, 191, 191), (191, 191, 0), (0, 191, 191), (0, 191, 0), (191, 0, 191), (191, 0, 0), (0, 0, 191)]
castellations = [(0, 0, 191), (19, 19, 19), (191, 0, 191), (19, 19, 19), (0, 191, 191), (19, 19, 19), (191, 191, 191)]
bottom = [(0, 33, 76), (255, 255, 255), (50, 0, 106), (19, 19, 19), (9, 9, 9), (19, 19, 19), (29, 29, 29), (19, 19, 19)]
bottom_widths = [125, 125, 125, 125, 33, 34, 33, 100]
smpte = np.zeros((height, width, 3), dtype=np.uint8)
for i, (top_colour, middle_colour) in enumerate(zip(bars, castellations)):
    smpte[:320, i * 100:(i + 1) * 100] = top_colour
    smpte[320:360, i * 100:(i + 1) * 100] = middle_colour
x = 0
for colour, bar_width in zip(bottom, bottom_widths):
    smpte[360:, x:x + bar_width] = colour
    x += bar_width
Image.fromarray(smpte).save(out / 'smpte_color_bars_700x480.png', optimize=True)

# Grey ramps: 8-bit 0..255 one column per level; 16-bit 0..65535 over 1024 columns (banding when reduced to 8 bit)
ramp8 = np.tile(np.arange(256, dtype=np.uint8), (64, 1))
Image.fromarray(ramp8).save(out / 'gradient_gray_8bit_256x64.png', optimize=True)
ramp16 = np.tile(np.linspace(0, 65535, 1024).round().astype(np.uint16), (64, 1))
Image.fromarray(ramp16).save(out / 'gradient_gray_16bit_1024x64.png', optimize=True)

# Step wedge: 17 steps 0, 16, ..., 240, 255
levels = [min(255, i * 16) for i in range(17)]
Image.fromarray(np.repeat(np.array([levels], dtype=np.uint8), 32, axis=1).repeat(64, axis=0)).save(
    out / 'step_wedge_17_steps_544x64.png', optimize=True)

# Hue sweep: HSV hue 0..359, full saturation and value
hue = np.array([[int(round(c * 255)) for c in colorsys.hsv_to_rgb(h / 360, 1, 1)] for h in range(360)], dtype=np.uint8)
Image.fromarray(np.tile(hue, (64, 1, 1))).save(out / 'hue_sweep_360x64.png', optimize=True)

# Gamma check: 1-pixel black/white lines (50 % light) next to solid 128 and 186. On a correct sRGB display (gamma ~2.2)
# the lines match 186; a viewer that scales the image without linear light turns them into 128.
gamma = np.zeros((128, 384), dtype=np.uint8)
gamma[0::2, :128] = 255
gamma[:, 128:256] = 186
gamma[:, 256:] = 128
Image.fromarray(gamma).save(out / 'gamma_lines_vs_186_and_128_384x128.png', optimize=True)

# ColorChecker Classic, 24 patches in 4 rows of 6, sRGB D65 values published by X-Rite (post-2009 formulation)
patches = [
    ('dark skin', (115, 82, 68)), ('light skin', (194, 150, 130)), ('blue sky', (98, 122, 157)),
    ('foliage', (87, 108, 67)), ('blue flower', (133, 128, 177)), ('bluish green', (103, 189, 170)),
    ('orange', (214, 126, 44)), ('purplish blue', (80, 91, 166)), ('moderate red', (193, 90, 99)),
    ('purple', (94, 60, 108)), ('yellow green', (157, 188, 64)), ('orange yellow', (224, 163, 46)),
    ('blue', (56, 61, 150)), ('green', (70, 148, 73)), ('red', (175, 54, 60)),
    ('yellow', (231, 199, 31)), ('magenta', (187, 86, 149)), ('cyan', (8, 133, 161)),
    ('white 9.5', (243, 243, 242)), ('neutral 8', (200, 200, 200)), ('neutral 6.5', (160, 160, 160)),
    ('neutral 5', (122, 122, 121)), ('neutral 3.5', (85, 85, 85)), ('black 2', (52, 52, 52)),
]
PATCH, GAP = 60, 10
checker = np.zeros((4 * (PATCH + GAP) + GAP, 6 * (PATCH + GAP) + GAP, 3), dtype=np.uint8)
layout = {}
for index, (name, rgb) in enumerate(patches):
    row, column = divmod(index, 6)
    left, top = GAP + column * (PATCH + GAP), GAP + row * (PATCH + GAP)
    checker[top:top + PATCH, left:left + PATCH] = rgb
    layout[name] = {'srgb': list(rgb), 'box': [left, top, left + PATCH, top + PATCH]}
Image.fromarray(checker).save(out / 'colorchecker_24_srgb.png', optimize=True)
(out / 'colorchecker_24_srgb.json').write_text(json.dumps(layout, indent=2) + '\n')


# Grey and tone charts; values per file in expected.json
def png_with_chunks(path, image, chunks):
    """Save a PNG and insert extra chunks (type, data) before the first IDAT."""
    buffer = io.BytesIO()
    image.save(buffer, 'PNG')
    data = buffer.getvalue()
    idat = data.index(b'IDAT') - 4
    extra = b''.join(struct.pack('>I', len(body)) + kind + body + struct.pack('>I', zlib.crc32(kind + body)) for kind, body in chunks)
    path.write_bytes(data[:idat] + extra + data[idat:])


def srgb_encode(linear):
    linear = np.asarray(linear, dtype=np.float64)
    return np.where(linear <= 0.0031308, 12.92 * linear, 1.055 * np.power(linear, 1 / 2.4) - 0.055)


def patches_row(values, size=64):
    return np.repeat(np.array([values], dtype=np.uint8), size, axis=1).repeat(size, axis=0)


expected = {}
rng = np.random.default_rng(2013)

near_black, near_white = list(range(0, 21)), list(range(235, 256))
Image.fromarray(patches_row(near_black)).save(out / 'near_black_steps_0_20_1344x64.png', optimize=True)
Image.fromarray(patches_row(near_white)).save(out / 'near_white_steps_235_255_1344x64.png', optimize=True)
expected['near_black_steps_0_20_1344x64.png'] = {'levels left to right': near_black, 'patch width': 64}
expected['near_white_steps_235_255_1344x64.png'] = {'levels left to right': near_white, 'patch width': 64}

# PLUGE (ITU-R BT.814) in 8-bit limited range: black 16, bars at -2 % (12), +2 % (20), +4 % (24), white patch 235.
# Brightness is right when the -2 % bar vanishes and the +2 % bar stays just visible.
pluge = np.full((480, 640), 16, dtype=np.uint8)
pluge[80:400, 120:180], pluge[80:400, 220:280], pluge[80:400, 320:380] = 12, 20, 24
pluge[80:200, 460:580] = 235
Image.fromarray(pluge).save(out / 'pluge_bt814_limited_range_640x480.png', optimize=True)
expected['pluge_bt814_limited_range_640x480.png'] = {'background': 16, 'bars x 120-180, 220-280, 320-380': [12, 20, 24], 'white x 460-580 y 80-200': 235,
                                                     'note': 'limited-range code values stored as full-range PNG; a viewer must not expand them'}

# High bit depth ramps: one column per level; sBIT says how many bits are significant
for bits in (10, 12, 16):
    levels = 1 << bits
    columns = min(levels, 4096)
    ramp = np.linspace(0, levels - 1, columns).round().astype(np.uint32) << (16 - bits)
    image = Image.fromarray(np.tile(ramp.astype(np.uint16), (64, 1)))
    png_with_chunks(out / f'gradient_gray_{bits}bit_sbit_{columns}x64.png', image, [(b'sBIT', bytes([bits]))])
    image.save(out / f'gradient_gray_{bits}bit_{columns}x64.tif', compression='tiff_adobe_deflate')
    expected[f'gradient_gray_{bits}bit_sbit_{columns}x64.png'] = {'significant bits': bits, 'columns': columns,
                                                                  'stored': f'level << {16 - bits} in 16 bit', 'step per column': (levels - 1) / (columns - 1)}
    expected[f'gradient_gray_{bits}bit_{columns}x64.tif'] = expected[f'gradient_gray_{bits}bit_sbit_{columns}x64.png']

# Narrow ramp 100..110 over 1024 columns: plain rounding (11 bands) vs random dither (no bands, fine noise)
narrow = np.tile(np.linspace(100, 110, 1024), (128, 1))
Image.fromarray(narrow.round().astype(np.uint8)).save(out / 'ramp_100_110_undithered_1024x128.png', optimize=True)
Image.fromarray(np.floor(narrow + rng.random(narrow.shape)).astype(np.uint8)).save(out / 'ramp_100_110_dithered_1024x128.png', optimize=True)
# Full ramp with +-0.5 level noise: banding vanishes if the pipeline keeps the noise
full = np.tile(np.linspace(0, 255, 1024), (128, 1))
Image.fromarray(np.clip(np.round(full + rng.uniform(-0.5, 0.5, full.shape)), 0, 255).astype(np.uint8)).save(
    out / 'ramp_0_255_half_level_noise_1024x128.png', optimize=True)
expected['ramp_100_110_undithered_1024x128.png'] = {'levels': '100..110, rounded', 'bands': 11}
expected['ramp_100_110_dithered_1024x128.png'] = {'levels': '100..110', 'dither': 'floor(x + uniform[0,1)), numpy seed 2013'}
expected['ramp_0_255_half_level_noise_1024x128.png'] = {'levels': '0..255', 'noise': 'uniform +-0.5 level, numpy seed 2013'}

# Gamma per channel and value: 1-px 0/255 lines (50 % linear light) next to solids for gamma 1.8, 2.2, 2.4 and sRGB
gammas = {'1.8': 255 * 0.5 ** (1 / 1.8), '2.2': 255 * 0.5 ** (1 / 2.2), '2.4': 255 * 0.5 ** (1 / 2.4), 'sRGB': 255 * float(srgb_encode(0.5))}
solids = {name: int(round(value)) for name, value in gammas.items()}
gamma_chart = np.zeros((4 * 96, 5 * 96, 3), dtype=np.uint8)
for row, channels in enumerate(((0,), (1,), (2,), (0, 1, 2))):
    top = row * 96
    for channel in channels:
        gamma_chart[top:top + 96:2, :96, channel] = 255
        for column, value in enumerate(solids.values(), 1):
            gamma_chart[top:top + 96, column * 96:(column + 1) * 96, channel] = value
Image.fromarray(gamma_chart).save(out / 'gamma_per_channel_480x384.png', optimize=True)
expected['gamma_per_channel_480x384.png'] = {'rows (96 px)': ['red', 'green', 'blue', 'grey'], 'column 0': '1-px lines 0/255 (50 % linear)',
                                             'columns 1-4 solid value': solids, 'reading': 'the matching solid is the display/viewer gamma'}

# Linear-light ramp vs sRGB-encoded ramp of the same light; gAMA 1.0 / sRGB chunks tell a colour-managed viewer how to show them
light = np.linspace(0, 1, 1024)
png_with_chunks(out / 'ramp_linear_light_gama_1.0_1024x64.png', Image.fromarray(np.tile((light * 65535).round().astype(np.uint16), (64, 1))),
                [(b'gAMA', struct.pack('>I', 100000))])
png_with_chunks(out / 'ramp_srgb_encoded_srgb_chunk_1024x64.png', Image.fromarray(np.tile((srgb_encode(light) * 65535).round().astype(np.uint16), (64, 1))),
                [(b'sRGB', bytes([0]))])
expected['ramp_linear_light_gama_1.0_1024x64.png'] = {'content': 'linear light 0..1, 16 bit', 'gAMA': 1.0,
                                                      'reading': 'looks like the sRGB ramp only if the viewer honours gAMA; otherwise too dark'}
expected['ramp_srgb_encoded_srgb_chunk_1024x64.png'] = {'content': 'same light, sRGB encoded, 16 bit', 'sRGB rendering intent': 'perceptual'}

# 18 % grey card and Zone System (zone V = 18 %, one stop per zone, 0 and X pure black and white)
grey18 = float(srgb_encode(0.18))
Image.new('RGB', (512, 512), (round(grey18 * 255),) * 3).save(out / 'grey_card_18_percent_512x512.png', optimize=True)
Image.fromarray(np.full((512, 512), round(grey18 * 65535), dtype=np.uint16)).save(out / 'grey_card_18_percent_16bit_512x512.png', optimize=True)
expected['grey_card_18_percent_512x512.png'] = {'linear': 0.18, 'sRGB 8 bit': round(grey18 * 255)}
expected['grey_card_18_percent_16bit_512x512.png'] = {'linear': 0.18, 'sRGB 16 bit': round(grey18 * 65535)}
zones = [0.0] + [min(1.0, 0.18 * 2 ** (zone - 5)) for zone in range(1, 10)] + [1.0]
zone_values = [int(round(float(srgb_encode(z)) * 255)) for z in zones]
Image.fromarray(patches_row(zone_values)).save(out / 'zone_system_11_steps_704x64.png', optimize=True)
expected['zone_system_11_steps_704x64.png'] = {'zones 0-X sRGB 8 bit': zone_values, 'linear': [round(z, 5) for z in zones],
                                               'note': 'zone IX and above clip at 1.0'}

(out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
