#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy"]
# ///
# Monitor and phone test images: full-screen solids per size, uniformity greys, black/white level steps, ANSI checkerboard,
# 1-px checkerboard and line pairs, sub-pixel order stripes, inversion pattern, overscan border with safe areas,
# aspect-ratio circles, convergence grid, original geometric test card. Layout and meaning in expected.json.
# Animated motion/frame-skip patterns are built with ffmpeg in the image container.
import json
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

out = Path(__file__).resolve().parent.parent
SIZES = {'1080p': (1920, 1080), '1440p': (2560, 1440), '2160p': (3840, 2160), '5k': (5120, 2880),
         'phone_1080x2400': (1080, 2400), 'phone_1170x2532': (1170, 2532), 'phone_1290x2796': (1290, 2796)}
SOLIDS = {'red': (255, 0, 0), 'green': (0, 255, 0), 'blue': (0, 0, 255), 'white': (255, 255, 255), 'black': (0, 0, 0),
          'cyan': (0, 255, 255), 'magenta': (255, 0, 255), 'yellow': (255, 255, 0)}
UNIFORMITY = (5, 10, 25, 50)
ASPECTS = {'4x3': (1440, 1080), '16x9': (1920, 1080), '21x9': (2520, 1080), '32x9': (3840, 1080), '1x1': (1080, 1080)}
SAFE = {'action safe 93 %': 0.93, 'title safe 90 %': 0.90}
expected = {}


def save(name, array, meaning):
    image = Image.fromarray(array) if isinstance(array, np.ndarray) else array
    image.save(out / name, optimize=True)
    expected[name] = meaning


def solids():
    for size_name, (w, h) in SIZES.items():
        for colour, rgb in SOLIDS.items():
            # palette mode: same pixels, a fraction of the size for full-screen fields
            image = Image.new('P', (w, h), 0)
            image.putpalette(list(rgb))
            save(f'solid_{colour}_{size_name}_{w}x{h}.png', image, {'rgb': list(rgb), 'use': 'dead/stuck pixel check'})
        for percent in UNIFORMITY:
            level = round(255 * percent / 100)
            image = Image.new('P', (w, h), 0)
            image.putpalette([level] * 3)
            save(f'uniformity_grey_{percent:02d}_percent_{size_name}_{w}x{h}.png', image,
                 {'level': level, 'use': 'backlight bleed, clouding, vignetting'})


def level_steps():
    w, h = SIZES['1080p']
    for name, levels, background in (('black_level_steps_1_to_20', range(1, 21), 0), ('white_saturation_steps_235_to_254', range(235, 255), 255)):
        array = np.full((h, w), background, dtype=np.uint8)
        boxes = {}
        for i, level in enumerate(levels):
            row, column = divmod(i, 5)
            left, top = 160 + column * 330, 140 + row * 210
            array[top:top + 160, left:left + 280] = level
            boxes[level] = [left, top, left + 280, top + 160]
        save(f'{name}_1920x1080.png', array, {'background': background, 'boxes x0 y0 x1 y1 per level': boxes,
                                               'reading': 'every box distinct from the background = no crushed blacks / clipped whites'})


def patterns():
    w, h = SIZES['1080p']
    y, x = np.mgrid[0:h, 0:w]
    ansi = ((x * 4 // w + y * 4 // h) % 2 * 255).astype(np.uint8)
    save('ansi_contrast_checkerboard_4x4_1920x1080.png', ansi, {'cells': '4x4, top left black', 'use': 'ANSI contrast: mean of white cells / mean of black cells'})
    save('checkerboard_1px_1920x1080.png', ((x + y) % 2 * 255).astype(np.uint8), {'use': 'scaling: any resampling turns it grey or moiré'})
    save('line_pairs_vertical_1px_1920x1080.png', (x % 2 * 255).astype(np.uint8), {'period px': 2})
    save('line_pairs_horizontal_1px_1920x1080.png', (y % 2 * 255).astype(np.uint8), {'period px': 2})
    save('line_pairs_vertical_2px_1920x1080.png', (x // 2 % 2 * 255).astype(np.uint8), {'period px': 4})

    # sub-pixel order: top half R,G,B columns, bottom half B,G,R; on an RGB-stripe panel the top looks like fine white lines
    stripes = np.zeros((h, w, 3), dtype=np.uint8)
    for channel in range(3):
        stripes[:h // 2, channel::3, channel] = 255
        stripes[h // 2:, (2 - channel)::3, channel] = 255
    save('subpixel_order_rgb_top_bgr_bottom_1920x1080.png', stripes,
         {'top half': 'columns R,G,B repeating', 'bottom half': 'columns B,G,R repeating',
          'reading': 'the half that looks like smoother white lines matches the panel order; neither on PenTile/WOLED'})

    # inversion: 1-px checkerboard of 50 % grey and red/green/blue pairs; panels with poor polarity inversion flicker
    inversion = np.zeros((h, w, 3), dtype=np.uint8)
    third = w // 3
    for i, channel in enumerate(range(3)):
        block = inversion[:, i * third:(i + 1) * third]
        cy, cx = np.mgrid[0:h, 0:block.shape[1]]
        on = (cx + cy) % 2 == 0
        block[on, channel] = 255
        block[~on] = 128
    save('inversion_checker_rgb_on_grey_1920x1080.png', inversion, {'thirds': ['red', 'green', 'blue'], 'pattern': '1-px checker of full channel and 128 grey'})


def overscan():
    for size_name in ('1080p', '2160p'):
        w, h = SIZES[size_name]
        image = Image.new('RGB', (w, h), (32, 32, 32))
        draw = ImageDraw.Draw(image)
        draw.rectangle([0, 0, w - 1, h - 1], outline=(255, 255, 255), width=1)
        boxes = {}
        for (label, fraction), colour in zip(SAFE.items(), ((0, 200, 0), (255, 200, 0))):
            mx, my = round(w * (1 - fraction) / 2), round(h * (1 - fraction) / 2)
            draw.rectangle([mx, my, w - 1 - mx, h - 1 - my], outline=colour, width=max(1, w // 960))
            boxes[label] = [mx, my, w - 1 - mx, h - 1 - my]
        save(f'overscan_border_safe_areas_{size_name}_{w}x{h}.png', image,
             {'border': '1 px white on the outermost pixels', 'safe areas x0 y0 x1 y1': boxes,
              'reading': 'the 1-px border must be fully visible; otherwise the display overscans or scales'})


def aspect_ratio():
    for name, (w, h) in ASPECTS.items():
        image = Image.new('RGB', (w, h), (0, 0, 0))
        draw = ImageDraw.Draw(image)
        r = h // 2 - 20
        draw.ellipse([w // 2 - r, h // 2 - r, w // 2 + r, h // 2 + r], outline=(255, 255, 255), width=4)
        draw.rectangle([w // 2 - r, h // 2 - r, w // 2 + r, h // 2 + r], outline=(0, 160, 255), width=4)
        for cx in (h // 4, w - h // 4):
            draw.ellipse([cx - h // 8, h // 2 - h // 8, cx + h // 8, h // 2 + h // 8], outline=(255, 120, 0), width=3)
        save(f'aspect_ratio_{name}_{w}x{h}.png', image, {'reading': 'circles round and squares square = no stretching', 'circle radius': r})


def convergence():
    w, h = SIZES['1080p']
    array = np.zeros((h, w, 3), dtype=np.uint8)
    array[::60, :] = 255
    array[:, ::60] = 255
    for cy in range(120, h, 240):
        for cx in range(120, w, 240):
            array[cy, cx - 20:cx + 21] = (255, 0, 0)
            array[cy - 20:cy + 21, cx] = (0, 0, 255)
            array[cy - 1:cy + 2, cx - 1:cx + 2] = (0, 255, 0)
    save('convergence_grid_1920x1080.png', array, {'grid': 'white 1-px lines every 60 px', 'crosses': 'red horizontal, blue vertical, green centre every 240 px'})


def test_card():
    for size_name in ('1080p', '2160p'):
        w, h = SIZES[size_name]
        s = w / 1920
        image = Image.new('RGB', (w, h), (64, 64, 64))
        draw = ImageDraw.Draw(image)
        for gx in range(0, w, round(120 * s)):
            draw.line([(gx, 0), (gx, h)], fill=(200, 200, 200), width=max(1, round(s)))
        for gy in range(0, h, round(120 * s)):
            draw.line([(0, gy), (w, gy)], fill=(200, 200, 200), width=max(1, round(s)))
        r = round(480 * s)
        draw.ellipse([w // 2 - r, h // 2 - r, w // 2 + r, h // 2 + r], fill=(24, 24, 24), outline=(255, 255, 255), width=max(2, round(3 * s)))
        bar_w, bar_top, bar_h = round(80 * s), h // 2 - round(300 * s), round(160 * s)
        for i, rgb in enumerate(((255, 255, 255), (255, 255, 0), (0, 255, 255), (0, 255, 0), (255, 0, 255), (255, 0, 0), (0, 0, 255), (0, 0, 0))):
            left = w // 2 - 4 * bar_w + i * bar_w
            draw.rectangle([left, bar_top, left + bar_w - 1, bar_top + bar_h - 1], fill=rgb)
        ramp_top = h // 2 - round(120 * s)
        for i in range(8 * bar_w):
            level = round(255 * i / (8 * bar_w - 1))
            draw.line([(w // 2 - 4 * bar_w + i, ramp_top), (w // 2 - 4 * bar_w + i, ramp_top + round(60 * s))], fill=(level,) * 3)
        burst_top = h // 2
        for k, period in enumerate((8, 6, 4, 3, 2)):
            left = w // 2 - 4 * bar_w + k * round(128 * s)
            for i in range(round(120 * s)):
                if i % period < period / 2:
                    draw.line([(left + i, burst_top), (left + i, burst_top + round(100 * s))], fill=(255, 255, 255))
        save(f'geometric_test_card_{size_name}_{w}x{h}.png', image,
             {'contents': 'grid every 120 px (scaled), centre circle, colour bars W Y C G M R B K, grey ramp, bursts of period 8/6/4/3/2 px',
              'note': 'original layout, not a broadcast card'})


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    solids()
    level_steps()
    patterns()
    overscan()
    aspect_ratio()
    convergence()
    test_card()
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print(len(expected), 'files')
