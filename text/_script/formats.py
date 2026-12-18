#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "fpdf2", "fonttools", "matplotlib"]
# ///
# More document and book formats from the same lorem text. Needs macOS textutil (DOC) and rar (CBR).
import io
import random
import struct
import subprocess
import textwrap
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from font import DEJAVU, dejavu_subset
from fpdf import FPDF
from PIL import Image, ImageDraw, ImageFilter, ImageFont

text = Path(__file__).resolve().parent.parent
src = text.parent / 'archive_compressed' / '_sourcefiles'
doc_dir, read_dir, pdf_dir = text / 'doc', text / 'read', text / 'pdf'
for d in (doc_dir, read_dir, pdf_dir):
    d.mkdir(exist_ok=True)

title = 'Lorem ipsum'
paragraphs = [' '.join((src / name).read_text().split()) for name in ('lorem1.txt', 'lorem2.txt')]
MTIME = 1372032000
DATE = (2013, 6, 24, 0, 0, 0)


def zip_write(path, files, stored_first=None):
    with zipfile.ZipFile(path, 'w') as archive:
        for name, data in files:
            info = zipfile.ZipInfo(name, DATE)
            info.compress_type = zipfile.ZIP_STORED if name == stored_first else zipfile.ZIP_DEFLATED
            archive.writestr(info, data)


# DOC (Word 97-2003) via textutil, from the HTML written by documents.py
subprocess.run(['textutil', '-convert', 'doc', str(doc_dir / 'lorem.html'), '-output', str(doc_dir / 'lorem.doc')], check=True)

# PostScript and EPS
lines = [title, ''] + [line for p in paragraphs for line in textwrap.wrap(p, 80) + ['']]


def ps_string(s):
    return '(' + s.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)') + ')'


ps = ['%!PS-Adobe-3.0', f'%%Title: {title}', '%%Creator: test_files', '%%Pages: 1', '%%BoundingBox: 0 0 612 792',
      '%%EndComments', '%%Page: 1 1', '/Helvetica-Bold findfont 18 scalefont setfont', '72 720 moveto ' + ps_string(title) + ' show',
      '/Helvetica findfont 10 scalefont setfont']
y = 696
for line in lines[2:]:
    ps.append(f'72 {y} moveto {ps_string(line)} show')
    y -= 13
ps += ['showpage', '%%Trailer', '%%EOF']
(doc_dir / 'lorem.ps').write_text('\n'.join(ps) + '\n')

eps = ['%!PS-Adobe-3.0 EPSF-3.0', '%%BoundingBox: 0 0 200 100', f'%%Title: {title}', '%%EndComments',
       '0 0 1 setrgbcolor 0 0 200 100 rectfill', '1 1 1 setrgbcolor', '/Helvetica-Bold findfont 24 scalefont setfont',
       '30 40 moveto ' + ps_string(title) + ' show', '%%EOF']
(doc_dir / 'lorem.eps').write_text('\n'.join(eps) + '\n')

# XPS (OpenXPS-compatible structure) with an embedded font
all_text = title + ''.join(paragraphs)
font = dejavu_subset(all_text)
glyphs = [f'<Glyphs Fill="#FF000000" FontUri="/Resources/DejaVuSans.ttf" FontRenderingEmSize="24" OriginX="96" OriginY="110" UnicodeString="{escape(title)}"/>']
y = 150
for line in lines[2:]:
    if line:
        glyphs.append(f'<Glyphs Fill="#FF000000" FontUri="/Resources/DejaVuSans.ttf" FontRenderingEmSize="11" OriginX="96" OriginY="{y}" UnicodeString="{escape(line)}"/>')
    y += 16
XPS = 'http://schemas.microsoft.com/xps/2005/06'
zip_write(doc_dir / 'lorem.xps', [
    ('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
     '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
     '<Default Extension="fdseq" ContentType="application/vnd.ms-package.xps-fixeddocumentsequence+xml"/>'
     '<Default Extension="fdoc" ContentType="application/vnd.ms-package.xps-fixeddocument+xml"/>'
     '<Default Extension="fpage" ContentType="application/vnd.ms-package.xps-fixedpage+xml"/>'
     '<Default Extension="ttf" ContentType="application/vnd.ms-opentype"/></Types>'),
    ('_rels/.rels', '<?xml version="1.0" encoding="UTF-8"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
     '<Relationship Id="R0" Type="http://schemas.microsoft.com/xps/2005/06/fixedrepresentation" Target="/FixedDocSeq.fdseq"/></Relationships>'),
    ('FixedDocSeq.fdseq', f'<FixedDocumentSequence xmlns="{XPS}"><DocumentReference Source="/Documents/1/FixedDoc.fdoc"/></FixedDocumentSequence>'),
    ('Documents/1/FixedDoc.fdoc', f'<FixedDocument xmlns="{XPS}"><PageContent Source="Pages/1.fpage"/></FixedDocument>'),
    ('Documents/1/Pages/1.fpage', f'<FixedPage xmlns="{XPS}" xml:lang="la" Width="816" Height="1056">' + ''.join(glyphs) + '</FixedPage>'),
    ('Documents/1/Pages/_rels/1.fpage.rels', '<?xml version="1.0" encoding="UTF-8"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
     '<Relationship Id="R1" Type="http://schemas.microsoft.com/xps/2005/06/required-resource" Target="/Resources/DejaVuSans.ttf"/></Relationships>'),
    ('Resources/DejaVuSans.ttf', font),
])

# VSDX (Visio): one rectangle with text
VISIO = 'http://schemas.microsoft.com/office/visio/2012/main'
REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
PKG = 'http://schemas.openxmlformats.org/package/2006/relationships'
rect = ''.join(f'<Row T="{t}" IX="{i}"><Cell N="X" V="{x}"/><Cell N="Y" V="{y}"/></Row>'
               for i, (t, x, y) in enumerate([('MoveTo', 0, 0), ('LineTo', 3, 0), ('LineTo', 3, 1), ('LineTo', 0, 1), ('LineTo', 0, 0)], 1))
zip_write(doc_dir / 'lorem.vsdx', [
    ('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
     '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
     '<Default Extension="xml" ContentType="application/xml"/>'
     '<Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>'
     '<Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/>'
     '<Override PartName="/visio/pages/page1.xml" ContentType="application/vnd.ms-visio.page+xml"/></Types>'),
    ('_rels/.rels', f'<?xml version="1.0" encoding="UTF-8"?>\n<Relationships xmlns="{PKG}">'
     '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/></Relationships>'),
    ('visio/document.xml', f'<?xml version="1.0" encoding="UTF-8"?>\n<VisioDocument xmlns="{VISIO}" xmlns:r="{REL}"><DocumentSettings/></VisioDocument>'),
    ('visio/_rels/document.xml.rels', f'<?xml version="1.0" encoding="UTF-8"?>\n<Relationships xmlns="{PKG}">'
     '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/></Relationships>'),
    ('visio/pages/pages.xml', f'<?xml version="1.0" encoding="UTF-8"?>\n<Pages xmlns="{VISIO}" xmlns:r="{REL}">'
     '<Page ID="0" NameU="Page-1" Name="Page-1"><PageSheet><Cell N="PageWidth" V="8.5"/><Cell N="PageHeight" V="11"/></PageSheet>'
     '<Rel r:id="rId1"/></Page></Pages>'),
    ('visio/pages/_rels/pages.xml.rels', f'<?xml version="1.0" encoding="UTF-8"?>\n<Relationships xmlns="{PKG}">'
     '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page1.xml"/></Relationships>'),
    ('visio/pages/page1.xml', f'<?xml version="1.0" encoding="UTF-8"?>\n<PageContents xmlns="{VISIO}" xmlns:r="{REL}"><Shapes>'
     '<Shape ID="1" Type="Shape" NameU="Rectangle"><Cell N="PinX" V="4.25"/><Cell N="PinY" V="5.5"/><Cell N="Width" V="3"/>'
     '<Cell N="Height" V="1"/><Cell N="LocPinX" V="1.5"/><Cell N="LocPinY" V="0.5"/>'
     f'<Section N="Geometry" IX="0">{rect}</Section><Text>{title}</Text></Shape></Shapes></PageContents>'),
])

# FictionBook 2
fb2 = f'''<?xml version="1.0" encoding="UTF-8"?>
<FictionBook xmlns="http://www.gribuser.ru/xml/fictionbook/2.0" xmlns:l="http://www.w3.org/1999/xlink">
<description><title-info><genre>reference</genre><author><first-name>Test</first-name><last-name>Files</last-name></author>
<book-title>{title}</book-title><lang>la</lang></title-info>
<document-info><author><nickname>test_files</nickname></author><date value="2013-06-24">2013-06-24</date><id>test-files-lorem</id><version>1.0</version></document-info>
</description>
<body><title><p>{title}</p></title><section>
''' + ''.join(f'<p>{escape(p)}</p>\n' for p in paragraphs) + '</section></body>\n</FictionBook>\n'
(read_dir / 'lorem.fb2').write_text(fb2)


# MOBI (Mobipocket 6, uncompressed PalmDOC)
def mobi(html):
    records = [html[i:i + 4096] for i in range(0, len(html), 4096)]
    full_name = title.encode()
    exth_records = [(100, b'Test Files'), (503, full_name), (524, b'la')]
    exth_body = b''.join(struct.pack('>II', t, len(d) + 8) + d for t, d in exth_records)
    exth = b'EXTH' + struct.pack('>II', 12 + len(exth_body), len(exth_records)) + exth_body
    exth += b'\0' * (-len(exth) % 4)
    palmdoc = struct.pack('>HHIHHHH', 1, 0, len(html), len(records), 4096, 0, 0)
    header = bytearray(b'\xff' * 232)
    struct.pack_into('>4sIIII', header, 0, b'MOBI', 232, 2, 65001, 0x54455354)
    struct.pack_into('>I', header, 20, 6)
    struct.pack_into('>I', header, 64, len(records) + 1)  # first non-book record
    struct.pack_into('>II', header, 68, 16 + 232 + len(exth), len(full_name))
    struct.pack_into('>IIII', header, 76, 0x16, 0, 0, 6)  # locale, input/output language, min version
    struct.pack_into('>I', header, 80 + 12, len(records) + 1)  # first image record
    struct.pack_into('>IIII', header, 96, 0, 0, 0, 0)  # huffman
    struct.pack_into('>I', header, 112, 0x50)  # EXTH present
    header[116:148] = b'\0' * 32
    struct.pack_into('>IIII', header, 152, 0xFFFFFFFF, 0, 0, 0)  # DRM
    header[168:176] = b'\0' * 8
    struct.pack_into('>HHI', header, 176, 1, len(records), 1)
    struct.pack_into('>IIII', header, 184, 0xFFFFFFFF, 1, 0xFFFFFFFF, 1)
    header[200:208] = b'\0' * 8
    struct.pack_into('>IIIII', header, 208, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    record0 = palmdoc + b'MOBI' + bytes(header[4:]) + exth + full_name + b'\0\0'
    record0 += b'\0' * (-len(record0) % 4)
    all_records = [record0] + records + [b'\xe9\x8e\r\n']
    offset = 78 + 8 * len(all_records) + 2
    table, body = b'', b''
    for i, r in enumerate(all_records):
        table += struct.pack('>IB', offset + len(body), 0) + (2 * i).to_bytes(3, 'big')
        body += r
    palm_time = MTIME + 2082844800
    pdb = b'Lorem_ipsum'.ljust(32, b'\0') + struct.pack('>HHIIIIII4s4sIIH', 0, 0, palm_time, palm_time, 0, 0, 0, 0,
                                                      b'BOOK', b'MOBI', 2 * len(all_records) - 1, 0, len(all_records))
    return pdb + table + b'\0\0' + body


mobi_html = (f'<html><head><guide></guide></head><body><h1>{title}</h1>'
             + ''.join(f'<p>{escape(p)}</p>' for p in paragraphs) + '</body></html>').encode()
(read_dir / 'lorem.mobi').write_bytes(mobi(mobi_html))

# Comic book archives: three pages and ComicInfo.xml
font_big = ImageFont.truetype(str(DEJAVU), 48)
pages = []
for number, colour in enumerate(['#d33', '#3a3', '#33d'], 1):
    page = Image.new('RGB', (400, 600), 'white')
    draw = ImageDraw.Draw(page)
    draw.rectangle([20, 20, 380, 580], outline='black', width=6)
    draw.rectangle([60, 120, 340, 400], fill=colour)
    draw.text((200, 480), f'Page {number}', fill='black', font=font_big, anchor='mm')
    buffer = io.BytesIO()
    page.save(buffer, 'PNG', optimize=True)
    pages.append((f'page_{number:02d}.png', buffer.getvalue()))
comic_info = ('<?xml version="1.0" encoding="utf-8"?>\n<ComicInfo xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
              f'<Title>{title}</Title><Series>Test Files</Series><Number>1</Number><Year>2013</Year><Month>6</Month>'
              '<Writer>Test Files</Writer><PageCount>3</PageCount><LanguageISO>la</LanguageISO></ComicInfo>\n')
zip_write(read_dir / 'lorem_comic.cbz', [('ComicInfo.xml', comic_info)] + pages)

# Scanned page: text only as an image, no text layer (for OCR)
dpi = 200
scan = Image.new('L', (int(8.27 * dpi), int(11.69 * dpi)), 250)
draw = ImageDraw.Draw(scan)
heading, body_font = ImageFont.truetype(str(DEJAVU), 44), ImageFont.truetype(str(DEJAVU), 26)
draw.text((160, 180), title, fill=20, font=heading)
y = 290
for p in paragraphs:
    for line in textwrap.wrap(p, 80):
        draw.text((160, y), line, fill=30, font=body_font)
        y += 40
    y += 30
rng = random.Random(1)
scan = scan.rotate(0.6, resample=Image.BICUBIC, fillcolor=250).filter(ImageFilter.GaussianBlur(0.6))
noise = Image.effect_noise(scan.size, 12)
scan = Image.blend(scan, noise, 0.08)
for _ in range(400):
    x, yy = rng.randrange(scan.width), rng.randrange(scan.height)
    scan.putpixel((x, yy), rng.randrange(0, 120))
buffer = io.BytesIO()
scan.save(buffer, 'JPEG', quality=55, dpi=(dpi, dpi))
document = FPDF(unit='pt', format=(595, 842))
document.set_creation_date(datetime(2013, 6, 24, tzinfo=timezone.utc))
document.add_page()
document.image(buffer, x=0, y=0, w=595, h=842)
document.output(str(pdf_dir / 'scanned_image_only_no_text_layer.pdf'))
