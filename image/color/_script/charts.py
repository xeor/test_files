#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy"]
# ///
# Test charts: SMPTE colour bars, grey ramps (8 and 16 bit), step wedge, hue sweep, gamma check, ColorChecker 24 (sRGB).
import colorsys
import json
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
