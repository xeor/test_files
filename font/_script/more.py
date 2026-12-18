#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["fonttools[woff]", "pillow"]
# ///
# More fonts from the "Test Files" glyphs in font.py: variable (wght), colour (COLRv0, COLRv1, sbix, CBDT, OpenType-SVG),
# BDF and PCF bitmap fonts, Type 1 (PFA, PFB), EOT (plain, XOR-obfuscated) and broken or hostile fonts.
import io
import struct
import zlib
from pathlib import Path

from fontTools.designspaceLib import AxisDescriptor, DesignSpaceDocument, InstanceDescriptor, SourceDescriptor
from fontTools.misc.psCharStrings import T1CharString, T2CharString
from fontTools.ttLib import TTFont, newTable
from fontTools.ttLib.tables import otTables as ot
from fontTools.ttLib.tables._g_l_y_f import Glyph, GlyphComponent
from fontTools.ttLib.tables.S_V_G_ import SVGDocument
from fontTools.ttLib.tables.sbixGlyph import Glyph as SbixGlyph
from fontTools.ttLib.tables.sbixStrike import Strike
from fontTools import varLib
from fontTools.cffLib import SubrsIndex
from fontTools.colorLib.builder import buildCOLR, buildCPAL
from PIL import Image, ImageDraw

from font import WIDTH, build, cmap, draw, shapes

font_dir = Path(__file__).resolve().parent.parent
dirs = {name: font_dir / name for name in ('variable', 'color', 'bitmap', 'type1', 'eot', 'edge_case')}
for d in dirs.values():
    d.mkdir(exist_ok=True)
COLOR_GLYPHS = ['T', 'E', 'S', 'F', 'I', 'L']  # consecutive glyph ids 2..7
PALETTE = [(0xE0, 0x3A, 0x3A), (0x2B, 0x6C, 0xD6), (0x2E, 0xA0, 0x4E), (0xF2, 0xB7, 0x05)]


def save(font, path):
    """Save without touching head.modified, so the files are reproducible."""
    font.recalcTimestamp = False
    font.save(path)


# --- Variable font: stroke 40 (wght 100) .. 100 (wght 400, the static font) .. 180 (wght 900)
def stroked(stroke):
    def adjust(lo, hi):
        if hi - lo != 100:
            return lo, hi
        middle = (lo + hi) / 2
        return round(middle - stroke / 2), round(middle + stroke / 2)
    def rect(x0, y0, x1, y1):
        (x0, x1), (y0, y1) = adjust(x0, x1), adjust(y0, y1)
        return x0, y0, x1, y1
    return {name: [rect(*r) for r in rects] for name, rects in shapes.items()}


doc = DesignSpaceDocument()
doc.addAxis(AxisDescriptor(tag='wght', name='Weight', minimum=100, default=400, maximum=900))
for weight, stroke, style in ((100, 40, 'Thin'), (400, 100, 'Regular'), (900, 180, 'Black')):
    source = SourceDescriptor(location={'Weight': weight}, styleName=style)
    source.font = build(cff=False, family='Test Files Variable', style='Regular', glyph_shapes=stroked(stroke))
    doc.addSource(source)
    doc.addInstance(InstanceDescriptor(familyName='Test Files Variable', styleName=style, location={'Weight': weight}))
variable, _, _ = varLib.build(doc)
save(variable, dirs['variable'] / 'test_files_variable_wght.ttf')
variable.flavor = 'woff2'
save(variable, dirs['variable'] / 'test_files_variable_wght.woff2')


# --- Colour fonts
def color_base(family):
    # Each colour glyph gets a background square glyph for layered formats
    glyph_shapes = {**shapes, 'square': [(0, -100, 600, 800)]}
    return build(cff=False, family=family, glyph_shapes=glyph_shapes)


def setup_cpal(font):
    font['CPAL'] = buildCPAL([[(r / 255, g / 255, b / 255, 1.0) for r, g, b in PALETTE],
                              [(b / 255, g / 255, r / 255, 1.0) for r, g, b in PALETTE]])  # second palette: swapped channels


def setup_colr(font, layers, version):
    font['COLR'] = buildCOLR(layers, version=version, glyphMap=font.getReverseGlyphMap())


# COLRv0: square in one colour, glyph on top in another
colrv0 = color_base('Test Files COLRv0')
setup_cpal(colrv0)
setup_colr(colrv0, {name: [('square', index % 4), (name, (index + 1) % 4)] for index, name in enumerate(COLOR_GLYPHS)}, 0)
save(colrv0, dirs['color'] / 'test_files_colrv0.ttf')

# COLRv1: linear, radial and sweep gradients, a transform and a composite
P = ot.PaintFormat


def stops(*indexes):
    return {'Extend': 'pad', 'ColorStop': [{'StopOffset': i / (len(indexes) - 1), 'PaletteIndex': p, 'Alpha': 1.0}
                                           for i, p in enumerate(indexes)]}


def paint_glyph(name, paint):
    return {'Format': P.PaintGlyph, 'Glyph': name, 'Paint': paint}


linear = {'Format': P.PaintLinearGradient, 'ColorLine': stops(0, 3), 'x0': 0, 'y0': 0, 'x1': 600, 'y1': 700, 'x2': 600, 'y2': 0}
radial = {'Format': P.PaintRadialGradient, 'ColorLine': stops(3, 1, 2), 'x0': 300, 'y0': 350, 'r0': 0, 'x1': 300, 'y1': 350, 'r1': 400}
sweep = {'Format': P.PaintSweepGradient, 'ColorLine': stops(0, 1, 2, 3, 0), 'centerX': 300, 'centerY': 350, 'startAngle': 0, 'endAngle': 360}
solid = {'Format': P.PaintSolid, 'PaletteIndex': 1, 'Alpha': 0.5}
colrv1_layers = {
    'T': paint_glyph('T', linear),
    'E': paint_glyph('E', radial),
    'S': paint_glyph('S', sweep),
    'F': {'Format': P.PaintColrLayers, 'Layers': [paint_glyph('square', solid), paint_glyph('F', linear)]},
    'I': {'Format': P.PaintRotateAroundCenter, 'angle': 15, 'centerX': 300, 'centerY': 350, 'Paint': paint_glyph('I', radial)},
    'L': {'Format': P.PaintComposite, 'CompositeMode': 'xor', 'SourcePaint': paint_glyph('L', linear),
          'BackdropPaint': paint_glyph('square', solid)},
}
colrv1 = color_base('Test Files COLRv1')
setup_cpal(colrv1)
setup_colr(colrv1, colrv1_layers, 1)
save(colrv1, dirs['color'] / 'test_files_colrv1.ttf')


def glyph_png(name, ppem, colour):
    """Glyph drawn at ppem pixels per em, height 1000 units (ascent 800), RGBA PNG."""
    scale = ppem / 1000
    width, height = round(WIDTH * scale), ppem
    image = Image.new('RGBA', (width, height), (0, 0, 0, 0))
    canvas = ImageDraw.Draw(image)
    for x0, y0, x1, y1 in shapes[name]:
        canvas.rectangle((round(x0 * scale), round((800 - y1) * scale), round(x1 * scale) - 1, round((800 - y0) * scale) - 1),
                         fill=(*colour, 255))
    out = io.BytesIO()
    image.save(out, 'PNG', optimize=True)
    return out.getvalue()


# sbix (Apple): PNG per glyph at 32 and 64 ppem
sbix_font = build(cff=False, family='Test Files sbix')
sbix = newTable('sbix')
sbix.version, sbix.flags = 1, 1
for ppem in (32, 64):
    strike = Strike(ppem=ppem, resolution=72)
    for index, name in enumerate(COLOR_GLYPHS):
        strike.glyphs[name] = SbixGlyph(glyphName=name, graphicType='png ', imageData=glyph_png(name, ppem, PALETTE[index % 4]),
                                        originOffsetX=0, originOffsetY=-round(200 * ppem / 1000))
    sbix.strikes[ppem] = strike
sbix_font['sbix'] = sbix
save(sbix_font, dirs['color'] / 'test_files_sbix.ttf')

# CBDT/CBLC (Google): PNG per glyph at 64 ppem, image format 17 (small metrics + PNG)
CBDT_PPEM = 64
cbdt_font = build(cff=False, family='Test Files CBDT')
first, last = (cbdt_font.getGlyphID(n) for n in (COLOR_GLYPHS[0], COLOR_GLYPHS[-1]))
line = ''.join(f'<{k} value="{v}"/>' for k, v in (('ascender', 51), ('descender', -13), ('widthMax', 38), ('caretSlopeNumerator', 0),
                                                   ('caretSlopeDenominator', 0), ('caretOffset', 0), ('minOriginSB', 0), ('minAdvanceSB', 0),
                                                   ('maxBeforeBL', 0), ('minAfterBL', 0), ('pad1', 0), ('pad2', 0)))
glyph_width = round(WIDTH * CBDT_PPEM / 1000)
cbdt_glyphs = ''.join(f'''<cbdt_bitmap_format_17 name="{name}"><SmallGlyphMetrics><height value="{CBDT_PPEM}"/><width value="{glyph_width}"/>
<BearingX value="0"/><BearingY value="{round(800 * CBDT_PPEM / 1000)}"/><Advance value="{glyph_width}"/></SmallGlyphMetrics>
<rawimagedata>{glyph_png(name, CBDT_PPEM, PALETTE[index % 4]).hex()}</rawimagedata></cbdt_bitmap_format_17>''' for index, name in enumerate(COLOR_GLYPHS))
cbdt_xml = dirs['color'] / '.cbdt.ttx'
cbdt_xml.write_text(f'''<?xml version="1.0" encoding="UTF-8"?>
<ttFont>
<CBLC><header version="3.0"/><strike index="0"><bitmapSizeTable>
<sbitLineMetrics direction="hori">{line}</sbitLineMetrics><sbitLineMetrics direction="vert">{line}</sbitLineMetrics>
<colorRef value="0"/><startGlyphIndex value="{first}"/><endGlyphIndex value="{last}"/><ppemX value="{CBDT_PPEM}"/><ppemY value="{CBDT_PPEM}"/>
<bitDepth value="32"/><flags value="1"/></bitmapSizeTable>
<eblc_index_sub_table_1 imageFormat="17" firstGlyphIndex="{first}" lastGlyphIndex="{last}">
{''.join(f'<glyphLoc name="{n}"/>' for n in COLOR_GLYPHS)}</eblc_index_sub_table_1></strike></CBLC>
<CBDT><header version="3.0"/><strikedata index="0">{cbdt_glyphs}</strikedata></CBDT>
</ttFont>
''')
cbdt_font.importXML(cbdt_xml)
cbdt_xml.unlink()
save(cbdt_font, dirs['color'] / 'test_files_cbdt.ttf')


# OpenType-SVG: one document per glyph, SVG y axis points down so outlines are mirrored by negating y
def svg_document(name, glyph_id, colour):
    rects = ''.join(f'<rect x="{x0}" y="{-y1}" width="{x1 - x0}" height="{y1 - y0}"/>' for x0, y0, x1, y1 in shapes[name])
    return (f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
            f'<defs><linearGradient id="g{glyph_id}" x1="0" y1="-700" x2="600" y2="0" gradientUnits="userSpaceOnUse">'
            f'<stop offset="0" stop-color="#{colour[0]:02x}{colour[1]:02x}{colour[2]:02x}"/><stop offset="1" stop-color="#000"/>'
            f'</linearGradient></defs><g id="glyph{glyph_id}" fill="url(#g{glyph_id})">{rects}</g></svg>')


svg_font = build(cff=False, family='Test Files SVG')
svg = newTable('SVG ')
svg.docList = [SVGDocument(svg_document(name, svg_font.getGlyphID(name), PALETTE[index % 4]), svg_font.getGlyphID(name),
                           svg_font.getGlyphID(name), False) for index, name in enumerate(COLOR_GLYPHS)]
svg_font['SVG '] = svg
save(svg_font, dirs['color'] / 'test_files_svg.ttf')

# --- Bitmap fonts: the 600 x 700 grid at 1/50 is 12 x 14 pixels
PX = 50
CELL_W, CELL_H = WIDTH // PX, 700 // PX
names = {code: name for code, name in sorted(cmap.items())}
glyph_list = ['.notdef', *names.values()]


def pixel_rows(name):
    rows = [[0] * CELL_W for _ in range(CELL_H)]
    for x0, y0, x1, y1 in shapes[name]:
        for y in range(y0 // PX, y1 // PX):
            for x in range(x0 // PX, x1 // PX):
                rows[CELL_H - 1 - y][x] = 1
    return rows


def row_bytes(row, pad):
    value = int(''.join(map(str, row)), 2) << (pad * 8 - len(row))
    return value.to_bytes(pad, 'big')


XLFD = f'-test_files-Test Files-Medium-R-Normal--{CELL_H}-140-75-75-C-{CELL_W * 10}-ISO10646-1'
bdf = [f'STARTFONT 2.1', f'FONT {XLFD}', f'SIZE {CELL_H} 75 75', f'FONTBOUNDINGBOX {CELL_W} {CELL_H} 0 0',
       'STARTPROPERTIES 8', 'FAMILY_NAME "Test Files"', 'WEIGHT_NAME "Medium"', f'PIXEL_SIZE {CELL_H}', f'FONT_ASCENT {CELL_H}',
       'FONT_DESCENT 0', 'DEFAULT_CHAR 0', 'CHARSET_REGISTRY "ISO10646"', 'CHARSET_ENCODING "1"', 'ENDPROPERTIES', f'CHARS {len(glyph_list)}']
for name in glyph_list:
    code = 0 if name == '.notdef' else next(c for c, n in names.items() if n == name)
    bdf += [f'STARTCHAR {name}', f'ENCODING {code}', f'SWIDTH {WIDTH} 0', f'DWIDTH {CELL_W} 0', f'BBX {CELL_W} {CELL_H} 0 0', 'BITMAP',
            *(row_bytes(row, 2).hex().upper() for row in pixel_rows(name)), 'ENDCHAR']
bdf.append('ENDFONT')
(dirs['bitmap'] / 'test_files_12x14.bdf').write_text('\n'.join(bdf) + '\n')


# PCF (X11 compiled bitmap font), big-endian data, glyph rows padded to 4 bytes
PCF_PROPERTIES, PCF_ACCELERATORS, PCF_METRICS, PCF_BITMAPS, PCF_BDF_ENCODINGS, PCF_SWIDTHS, PCF_GLYPH_NAMES, PCF_BDF_ACCELERATORS = (
    1 << i for i in range(9) if i != 4)
FMT = 0x0C  # PCF_BYTE_MASK | PCF_BIT_MASK: most significant byte and bit first
FMT_BITMAP = FMT | 2  # glyph rows padded to 4 bytes


def pad4(data):
    return data + b'\0' * (-len(data) % 4)


def metric(left, right, width, ascent, descent):
    return struct.pack('>hhhhhH', left, right, width, ascent, descent, 0)


glyph_metric = metric(0, CELL_W, CELL_W, CELL_H, 0)
strings, props = b'', []
for key, value in (('FONT', XLFD), ('FAMILY_NAME', 'Test Files'), ('WEIGHT_NAME', 'Medium'), ('PIXEL_SIZE', CELL_H),
                   ('FONT_ASCENT', CELL_H), ('FONT_DESCENT', 0), ('DEFAULT_CHAR', 0), ('CHARSET_REGISTRY', 'ISO10646'),
                   ('CHARSET_ENCODING', '1')):
    name_offset = len(strings)
    strings += key.encode() + b'\0'
    if isinstance(value, str):
        props.append(struct.pack('>ibi', name_offset, 1, len(strings)))
        strings += value.encode() + b'\0'
    else:
        props.append(struct.pack('>ibi', name_offset, 0, value))
properties = (struct.pack('<i', FMT) + struct.pack('>i', len(props)) + b''.join(props) + b'\0' * (-len(props) % 4)
              + struct.pack('>i', len(strings)) + strings)
accelerators = (struct.pack('<i', FMT) + bytes([1, 1, 1, 1, 1, 0, 0, 0]) + struct.pack('>iii', CELL_H, 0, 0) + glyph_metric * 2)
metrics = struct.pack('<i', FMT) + struct.pack('>i', len(glyph_list)) + glyph_metric * len(glyph_list)
glyph_bitmaps = [b''.join(row_bytes(row, 4) for row in pixel_rows(name)) for name in glyph_list]
offsets = [sum(map(len, glyph_bitmaps[:i])) for i in range(len(glyph_bitmaps))]
total = sum(map(len, glyph_bitmaps))
bitmaps = (struct.pack('<i', FMT_BITMAP) + struct.pack('>i', len(glyph_list)) + struct.pack(f'>{len(offsets)}i', *offsets)
           + struct.pack('>4i', *(len(glyph_list) * CELL_H * -(-CELL_W // (8 * pad)) * pad for pad in (1, 2, 4, 8)))  # per row padding
           + b''.join(glyph_bitmaps))
codes = {0: 0, **{code: glyph_list.index(name) for code, name in names.items()}}
first_code, last_code = 0, max(codes)
encodings = (struct.pack('<i', FMT) + struct.pack('>5h', first_code, last_code, 0, 0, 0)
             + struct.pack(f'>{last_code + 1}H', *(codes.get(c, 0xFFFF) for c in range(last_code + 1))))
swidths = struct.pack('<i', FMT) + struct.pack('>i', len(glyph_list)) + struct.pack(f'>{len(glyph_list)}i', *[WIDTH] * len(glyph_list))
name_blob = b''.join(n.encode() + b'\0' for n in glyph_list)
name_offsets = [sum(len(n) + 1 for n in glyph_list[:i]) for i in range(len(glyph_list))]
glyph_names = (struct.pack('<i', FMT) + struct.pack('>i', len(glyph_list)) + struct.pack(f'>{len(glyph_list)}i', *name_offsets)
               + struct.pack('>i', len(name_blob)) + name_blob)
tables = [(PCF_PROPERTIES, FMT, properties), (PCF_ACCELERATORS, FMT, accelerators), (PCF_METRICS, FMT, metrics),
          (PCF_BITMAPS, FMT_BITMAP, bitmaps), (PCF_BDF_ENCODINGS, FMT, encodings), (PCF_SWIDTHS, FMT, swidths),
          (PCF_GLYPH_NAMES, FMT, glyph_names), (PCF_BDF_ACCELERATORS, FMT, accelerators)]
offset = 8 + 16 * len(tables)
toc, body = b'', b''
for kind, fmt, data in tables:
    toc += struct.pack('<4i', kind, fmt, len(data), offset + len(body))
    body += pad4(data)
(dirs['bitmap'] / 'test_files_12x14.pcf').write_bytes(b'\x01fcp' + struct.pack('<i', len(tables)) + toc + body)


# --- Type 1 (PostScript): eexec-encrypted private part, charstrings encrypted with lenIV 4
def encrypt(data, key, prefix=b'\0\0\0\0'):
    out = bytearray()
    for byte in prefix + data:
        cipher = byte ^ (key >> 8)
        key = ((cipher + key) * 52845 + 22719) & 0xFFFF
        out.append(cipher)
    return bytes(out)


def t1_program(rects):
    """Type 1 charstring program: side bearing 0, rectangles drawn with relative moves and lines."""
    program, current = [0, WIDTH, 'hsbw'], (0, 0)
    for x0, y0, x1, y1 in rects:
        program += [x0 - current[0], y0 - current[1], 'rmoveto', 0, y1 - y0, 'rlineto', x1 - x0, 0, 'rlineto',
                    0, y0 - y1, 'rlineto', 'closepath']
        current = (x0, y0)
    return program + ['endchar']


def charstring(program):
    cs = T1CharString(program=program)
    cs.compile()
    return encrypt(cs.bytecode, 4330)


DIGIT_NAMES = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine']
T1_NAMES = {name: DIGIT_NAMES[int(name[-1])] if name.startswith('digit_') else name for name in shapes}
subrs = [[3, 0, 'callothersubr', 'pop', 'pop', 'setcurrentpoint', 'return'], [0, 1, 'callothersubr', 'return'],
         [0, 2, 'callothersubr', 'return'], ['return']]
private = [b'dup /Private 8 dict dup begin', b'/RD {string currentfile exch readstring pop} executeonly def',
           b'/ND {noaccess def} executeonly def', b'/NP {noaccess put} executeonly def', b'/BlueValues [] def',
           b'/MinFeature {16 16} def', b'/password 5839 def', f'/Subrs {len(subrs)} array'.encode()]
for index, program in enumerate(subrs):
    data = charstring(program)
    private.append(f'dup {index} {len(data)} RD '.encode() + data + b' NP')
private += [b'ND', f'2 index /CharStrings {len(shapes)} dict dup begin'.encode()]
for name, rects in shapes.items():
    data = charstring(t1_program(rects))
    private.append(f'/{T1_NAMES[name]} {len(data)} RD '.encode() + data + b' ND')
private += [b'end', b'end', b'readonly put', b'noaccess put', b'dup /FontName get exch definefont pop', b'mark currentfile closefile', b'']
encrypted = encrypt(b'\n'.join(private), 55665)
encoding = ''.join(f'dup {code} /{T1_NAMES[name]} put\n' for code, name in sorted(cmap.items()))
clear = f'''%!PS-AdobeFont-1.0: TestFiles-Regular 001.000
%%Title: TestFiles-Regular
%%CreationDate: Mon Jun 24 12:00:00 2013
%%Copyright: Public domain (Unlicense)
11 dict begin
/FontInfo 9 dict dup begin
/version (001.000) readonly def
/Notice (Public domain \\(Unlicense\\)) readonly def
/FullName (Test Files Regular) readonly def
/FamilyName (Test Files) readonly def
/Weight (Regular) readonly def
/ItalicAngle 0 def
/isFixedPitch true def
/UnderlinePosition -100 def
/UnderlineThickness 50 def
end readonly def
/FontName /TestFiles-Regular def
/Encoding 256 array
0 1 255 {{1 index exch /.notdef put}} for
{encoding}readonly def
/PaintType 0 def
/FontType 1 def
/FontMatrix [0.001 0 0 0.001 0 0] readonly def
/FontBBox {{0 0 600 700}} readonly def
currentdict end
currentfile eexec
'''.encode()
trailer = ('0' * 64 + '\n') * 8 + 'cleartomark\n'
hex_lines = '\n'.join(encrypted.hex()[i:i + 64] for i in range(0, len(encrypted) * 2, 64))
(dirs['type1'] / 'test_files.pfa').write_bytes(clear + hex_lines.encode() + b'\n' + trailer.encode())
segments = [(1, clear), (2, encrypted), (1, trailer.encode())]
(dirs['type1'] / 'test_files.pfb').write_bytes(b''.join(struct.pack('<BBI', 0x80, kind, len(data)) + data for kind, data in segments)
                                               + b'\x80\x03')

# --- EOT (Embedded OpenType, version 0x00020001), uncompressed; one plain, one XOR 0x50 obfuscated
ttf_bytes = (font_dir / 'test_files.ttf').read_bytes()
ttf = TTFont(io.BytesIO(ttf_bytes))


PANOSE = ('bFamilyType', 'bSerifStyle', 'bWeight', 'bProportion', 'bContrast', 'bStrokeVariation', 'bArmStyle', 'bLetterForm',
          'bMidline', 'bXHeight')


def eot(font_data, xor):
    os2, head, name = ttf['OS/2'], ttf['head'], ttf['name']

    def name_field(name_id):
        value = name.getDebugName(name_id).encode('utf-16-le')
        return struct.pack('<HH', 0, len(value)) + value

    if xor:
        font_data = bytes(b ^ 0x50 for b in font_data)
    root = 'https://test-files.example/\0'.encode('utf-16-le')
    body = (struct.pack('<I', 0x00020001) + struct.pack('<I', 0x10000000 if xor else 0) + bytes(getattr(os2.panose, field) for field in PANOSE)
            + struct.pack('<BBIHH', 1, 0, os2.usWeightClass, os2.fsType, 0x504C)
            + struct.pack('<4I', os2.ulUnicodeRange1, os2.ulUnicodeRange2, os2.ulUnicodeRange3, os2.ulUnicodeRange4)
            + struct.pack('<2I', os2.ulCodePageRange1, os2.ulCodePageRange2) + struct.pack('<I', head.checkSumAdjustment)
            + b'\0' * 16 + name_field(1) + name_field(2) + name_field(5) + name_field(4) + struct.pack('<HH', 0, len(root)) + root)
    return struct.pack('<II', 8 + len(body) + len(font_data), len(font_data)) + body + font_data


(dirs['eot'] / 'test_files.eot').write_bytes(eot(ttf_bytes, xor=False))
(dirs['eot'] / 'test_files_xor_obfuscated.eot').write_bytes(eot(ttf_bytes, xor=True))


# --- Broken and hostile fonts, all derived from test_files.ttf / test_files.otf
def table_record(data, tag):
    count = struct.unpack('>H', data[4:6])[0]
    for i in range(count):
        at = 12 + 16 * i
        if data[at:at + 4] == tag:
            checksum, offset, length = struct.unpack('>III', data[at + 4:at + 16])
            return at, offset, length
    raise KeyError(tag)


def patched(data, at, fmt, *values):
    data = bytearray(data)
    struct.pack_into(fmt, data, at, *values)
    return bytes(data)


edge = dirs['edge_case']
(edge / 'broken_truncated.ttf').write_bytes(ttf_bytes[:len(ttf_bytes) // 2])
_, glyf_offset, glyf_length = table_record(ttf_bytes, b'glyf')
(edge / 'broken_table_checksums.ttf').write_bytes(patched(ttf_bytes, glyf_offset + 2, '>h', 1))  # glyf data changed, checksum not
(edge / 'broken_num_tables_65535.ttf').write_bytes(patched(ttf_bytes, 4, '>H', 0xFFFF))
glyf_record, _, _ = table_record(ttf_bytes, b'glyf')
(edge / 'broken_table_offset_past_eof.ttf').write_bytes(patched(ttf_bytes, glyf_record + 8, '>I', len(ttf_bytes) + 0x10000))
_, loca_offset, loca_length = table_record(ttf_bytes, b'loca')
loca_format = struct.unpack('>h', ttf_bytes[table_record(ttf_bytes, b'head')[1] + 50:][:2])[0]
last_loca = loca_offset + loca_length - (4 if loca_format else 2)
(edge / 'broken_loca_past_glyf.ttf').write_bytes(
    patched(ttf_bytes, last_loca, '>I' if loca_format else '>H', (glyf_length + 0x1000) // (1 if loca_format else 2)))
_, hhea_offset, _ = table_record(ttf_bytes, b'hhea')
(edge / 'broken_hhea_number_of_hmetrics_too_large.ttf').write_bytes(patched(ttf_bytes, hhea_offset + 34, '>H', 1000))
_, maxp_offset, _ = table_record(ttf_bytes, b'maxp')
(edge / 'broken_maxp_zero_glyphs.ttf').write_bytes(patched(ttf_bytes, maxp_offset + 4, '>H', 0))
_, name_offset, _ = table_record(ttf_bytes, b'name')
(edge / 'broken_name_string_offset_out_of_range.ttf').write_bytes(patched(ttf_bytes, name_offset + 6 + 10, '>H', 0xFFF0))

bad_cmap = TTFont(io.BytesIO(ttf_bytes))
for subtable in bad_cmap['cmap'].tables:
    subtable.cmap[ord('T')] = 'glyph9999'  # fontTools compiles "glyphNNNN" as id NNNN, past numGlyphs
save(bad_cmap, edge / 'broken_cmap_glyph_id_past_num_glyphs.ttf')

woff = (font_dir / 'test_files.woff').read_bytes()
(edge / 'broken_woff_length_mismatch.woff').write_bytes(patched(woff, 8, '>I', len(woff) + 1000))
woff2 = bytearray((font_dir / 'test_files.woff2').read_bytes())
for at in range(len(woff2) - 40, len(woff2) - 8):
    woff2[at] ^= 0xFF
(edge / 'broken_woff2_corrupt_brotli.woff2').write_bytes(bytes(woff2))

# Hostile: composite glyph that contains itself
loop = TTFont(io.BytesIO(ttf_bytes))
loop.recalcBBoxes = False
component = GlyphComponent()
component.glyphName, component.x, component.y, component.flags = 'I', 0, 0, 0
composite = Glyph()
composite.numberOfContours, composite.components = -1, [component]
composite.xMin, composite.yMin, composite.xMax, composite.yMax = 250, 0, 350, 700
loop['glyf']['I'] = composite
save(loop, edge / 'glyf_composite_self_reference_loop.ttf')

# Hostile: CFF subroutine that calls itself
cff_loop = TTFont(font_dir / 'test_files.otf')
cff_loop.recalcBBoxes = False
top = cff_loop['CFF '].cff[0]
subroutines = SubrsIndex()
subroutines.append(T2CharString(program=[-107, 'callsubr', 'return'], private=top.Private, globalSubrs=top.GlobalSubrs))
top.Private.Subrs = subroutines
top.CharStrings['I'] = T2CharString(program=[-107, 'callsubr', 'endchar'], private=top.Private, globalSubrs=top.GlobalSubrs)
save(cff_loop, edge / 'cff_subroutine_recursion_loop.otf')
