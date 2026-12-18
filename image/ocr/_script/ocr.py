#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy", "matplotlib"]
# ///
# OCR test images (DejaVu fonts from matplotlib) and expected.json: the true text per image and what
# `tesseract <image> - -l eng --psm 3` reads (requires tesseract on PATH; version recorded per file).
import json
import subprocess
from pathlib import Path

import matplotlib
import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

out = Path(__file__).resolve().parent.parent
FONTS = Path(matplotlib.get_data_path()) / 'fonts' / 'ttf'
SANS, SERIF, MONO = (str(FONTS / name) for name in ('DejaVuSans.ttf', 'DejaVuSerif.ttf', 'DejaVuSansMono.ttf'))
MARGIN = 40

ENGLISH = ('The quick brown fox jumps over the lazy dog.\n'
           'Invoice 2013-06-24, total due: 1,234.50 EUR.\n'
           'Contact: support@example.com, +47 22 33 44 55.')
NORWEGIAN = ('Blåbærsyltetøy på brødskiva i Ålesund.\n'
             'Ærlig talt, Østfold er større enn du tror.\n'
             'Søndag kl. 13.45: æ ø å Æ Ø Å.')
CONFUSABLES = ('0O o0 1lI| Il1 5S 8B 2Z rn m vv w\n'
               'cl d nn m 6b 9g q rnm.rn 0.O1')
COLUMNS = (['Left column, first line.', 'Left column, second line.', 'Left column, third line.'],
           ['Right column, first line.', 'Right column, second line.', 'Right column, third line.'])
TABLE = [('Country', 'Capital', 'Population'), ('Norway', 'Oslo', '5 550 203'),
         ('Sweden', 'Stockholm', '10 551 707'), ('Denmark', 'Copenhagen', '5 946 984')]
RECEIPT = ('TEST FILES KIOSK\n'
           'Storgata 1, 0155 Oslo\n'
           '2013-06-24 13:45\n'
           '--------------------------\n'
           'Coffee             42.00\n'
           'Cinnamon bun       39.50\n'
           'Water 0.5 l        29.00\n'
           '--------------------------\n'
           'TOTAL             110.50\n'
           'VAT 15%            14.41\n'
           'Card **** 1234')


def text_image(text, font=SANS, size=28, fg=0, bg=255, spacing=10):
    face = ImageFont.truetype(font, size)
    left, top, right, bottom = ImageDraw.Draw(Image.new('L', (1, 1))).multiline_textbbox((0, 0), text, font=face, spacing=spacing)
    image = Image.new('L', (right + 2 * MARGIN, bottom + 2 * MARGIN), bg)
    ImageDraw.Draw(image).multiline_text((MARGIN, MARGIN), text, font=face, fill=fg, spacing=spacing)
    return image


def columns_image():
    face = ImageFont.truetype(SANS, 24)
    image = Image.new('L', (1000, 3 * 40 + 2 * MARGIN), 255)
    draw = ImageDraw.Draw(image)
    for x, lines in zip((MARGIN, 540), COLUMNS):
        for row, line in enumerate(lines):
            draw.text((x, MARGIN + row * 40), line, font=face, fill=0)
    return image


def table_image():
    face = ImageFont.truetype(SANS, 24)
    widths, row_height = (200, 220, 200), 50
    image = Image.new('L', (sum(widths) + 2 * MARGIN, len(TABLE) * row_height + 2 * MARGIN), 255)
    draw = ImageDraw.Draw(image)
    for row, cells in enumerate(TABLE):
        x = MARGIN
        for width, cell in zip(widths, cells):
            top = MARGIN + row * row_height
            draw.rectangle((x, top, x + width, top + row_height), outline=0, width=2)
            draw.text((x + 12, top + 12), cell, font=ImageFont.truetype(SANS if row else str(FONTS / 'DejaVuSans-Bold.ttf'), 24), fill=0)
            x += width
    return image


def noisy_scan(image):
    rng = np.random.default_rng(20130624)
    pixels = np.asarray(image.rotate(-1.5, resample=Image.BICUBIC, expand=True, fillcolor=255).filter(ImageFilter.GaussianBlur(0.8)), dtype=np.float32)
    pixels = pixels * 0.85 + 25 + rng.normal(0, 18, pixels.shape)
    speckle = rng.random(pixels.shape)
    pixels[speckle < 0.003] = 0
    pixels[speckle > 0.997] = 255
    return Image.fromarray(np.clip(pixels, 0, 255).astype(np.uint8))


def table_text():
    return '\n'.join(' | '.join(cells) for cells in TABLE)


images = {
    'clean_english.png': (text_image(ENGLISH), ENGLISH, 'DejaVu Sans 28 px, black on white'),
    'clean_norwegian.png': (text_image(NORWEGIAN), NORWEGIAN, 'æøå; the eng model misreads them, use -l nor'),
    'serif_italic_mono.png': (Image.fromarray(np.vstack([
        np.asarray(text_image('Serif: The quick brown fox.', SERIF).crop((0, 0, 760, 100))),
        np.asarray(text_image('Italic: The quick brown fox.', str(FONTS / 'DejaVuSans-Oblique.ttf')).crop((0, 0, 760, 100))),
        np.asarray(text_image('Mono: The quick brown fox.', MONO).crop((0, 0, 760, 100)))])),
        'Serif: The quick brown fox.\nItalic: The quick brown fox.\nMono: The quick brown fox.', 'three font styles'),
    'rotated_90.png': (text_image(ENGLISH).rotate(90, expand=True), ENGLISH, 'rotated 90 degrees counter-clockwise; needs orientation detection (--psm 1 with osd)'),
    'skewed_3_degrees.png': (text_image(ENGLISH).rotate(3, resample=Image.BICUBIC, expand=True, fillcolor=255), ENGLISH, 'rotated 3 degrees (deskew)'),
    'low_resolution.png': (text_image(ENGLISH, size=10, spacing=3), ENGLISH, '10 px text, about 72 dpi'),
    'noisy_scan.jpg': (noisy_scan(text_image(ENGLISH)), ENGLISH, 'JPEG q60, grey background, blur, Gaussian and salt-and-pepper noise, 1.5 degree skew'),
    'white_on_black.png': (text_image(ENGLISH, fg=255, bg=0), ENGLISH, 'inverted'),
    'low_contrast.png': (text_image(ENGLISH, fg=200, bg=225), ENGLISH, 'grey 200 on grey 225'),
    'two_columns.png': (columns_image(), '\n'.join(COLUMNS[0] + COLUMNS[1]), 'two columns; reading order is the left column, then the right'),
    'table.png': (table_image(), table_text(), 'ruled table, cells separated by " | " in the expected text'),
    'receipt.png': (text_image(RECEIPT, MONO, size=22, spacing=8), RECEIPT, 'monospace receipt, fictional shop'),
    'confusables.png': (text_image(CONFUSABLES, MONO), CONFUSABLES, '0/O, 1/l/I, 5/S, rn/m, cl/d in a monospace font'),
}

version = subprocess.run(['tesseract', '--version'], capture_output=True, text=True, check=True).stdout.splitlines()[0]
expected = {}
for name, (image, text, note) in images.items():
    path = out / name
    image.save(path, optimize=True, **({'quality': 60} if path.suffix == '.jpg' else {}))
    result = subprocess.run(['tesseract', str(path), '-', '-l', 'eng', '--psm', '3'], capture_output=True, text=True, check=True)
    expected[name] = {'text': text, 'note': note, 'tesseract': {'version': version, 'command': 'tesseract <image> - -l eng --psm 3',
                                                                 'text': result.stdout.strip()}}
(out / 'expected.json').write_text(json.dumps(expected, indent=2, ensure_ascii=False) + '\n')
