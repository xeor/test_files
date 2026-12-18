#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["fonttools[woff]"]
# ///
# A tiny font "Test Files" with blocky glyphs for space, T, E, S, F, I, L, 0-9 (digits are boxes)
from pathlib import Path

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.t2CharStringPen import T2CharStringPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTCollection, TTFont

out = Path(__file__).resolve().parent.parent
UNITS, WIDTH = 1000, 600

# Rectangles (x0, y0, x1, y1) per glyph on a 600 x 700 grid
shapes = {
    '.notdef': [(50, 0, 550, 50), (50, 650, 550, 700), (50, 0, 100, 700), (500, 0, 550, 700)],
    'space': [],
    'T': [(50, 600, 550, 700), (250, 0, 350, 600)],
    'E': [(50, 0, 150, 700), (150, 600, 550, 700), (150, 300, 450, 400), (150, 0, 550, 100)],
    'S': [(50, 600, 550, 700), (50, 400, 150, 600), (50, 300, 550, 400), (450, 100, 550, 300), (50, 0, 550, 100)],
    'F': [(50, 0, 150, 700), (150, 600, 550, 700), (150, 300, 450, 400)],
    'I': [(250, 0, 350, 700)],
    'L': [(50, 0, 150, 700), (150, 0, 550, 100)],
}
for digit in '0123456789':
    shapes[f'digit_{digit}'] = [(50, 0, 550, 100), (50, 600, 550, 700), (50, 100, 150, 600), (450, 100, 550, 600)]
cmap = {32: 'space', **{ord(c): c for c in 'TESFIL'}, **{ord(d): f'digit_{d}' for d in '0123456789'}}


def draw(pen, rectangles):
    for x0, y0, x1, y1 in rectangles:
        pen.moveTo((x0, y0))
        pen.lineTo((x0, y1))
        pen.lineTo((x1, y1))
        pen.lineTo((x1, y0))
        pen.closePath()


def build(cff, family='Test Files', style='Regular', glyph_shapes=None):
    glyph_shapes = glyph_shapes or shapes
    order = list(glyph_shapes)
    builder = FontBuilder(UNITS, isTTF=not cff)
    builder.setupGlyphOrder(order)
    builder.setupCharacterMap(cmap)
    if cff:
        charstrings = {}
        for name, rectangles in glyph_shapes.items():
            pen = T2CharStringPen(WIDTH, None)
            draw(pen, rectangles)
            charstrings[name] = pen.getCharString()
        builder.setupCFF(f'{family.replace(" ", "")}-{style}', {'FullName': f'{family} {style}'}, charstrings, {})
    else:
        glyphs = {}
        for name, rectangles in glyph_shapes.items():
            pen = TTGlyphPen(None)
            draw(pen, rectangles)
            glyphs[name] = pen.glyph()
        builder.setupGlyf(glyphs)
    builder.setupHorizontalMetrics({name: (WIDTH, 50 if glyph_shapes[name] else 0) for name in order})
    builder.setupHorizontalHeader(ascent=800, descent=-200)
    builder.setupNameTable({'familyName': family, 'styleName': style, 'fullName': f'{family} {style}', 'psName': f'{family.replace(" ", "")}-{style}', 'uniqueFontIdentifier': f'test_files:{style}', 'copyright': 'Public domain (Unlicense)', 'version': 'Version 1.000'})
    builder.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200)
    builder.setupPost()
    builder.updateHead(created=3454876800, modified=3454876800)
    return builder.font


def main():
    ttf = build(cff=False)
    ttf.save(out / 'test_files.ttf')
    build(cff=True).save(out / 'test_files.otf')
    for flavor in ('woff', 'woff2'):
        font = TTFont(out / 'test_files.ttf')
        font.flavor = flavor
        font.save(out / f'test_files.{flavor}')

    collection = TTCollection()
    collection.fonts = [build(cff=False, style='Regular'), build(cff=False, style='Bold')]
    collection.save(out / 'test_files.ttc')


if __name__ == '__main__':
    main()
