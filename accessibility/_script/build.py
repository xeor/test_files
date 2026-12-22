#!/usr/bin/env python3
# Accessibility test files, each with a known defect (or none), and what the checkers say. Runs in _script/Containerfile:
#   _script/container.sh accessibility
# pdf/      hand-built PDF/UA-1 that should pass, one defect per variant, PDF/UA-2 attempt; veraPDF ua1, ua2, wcag2m (WCAG 2.2 machine, PDF 1.7)
# html/     one WCAG failure per page (intended axe rule in the file name list below), a passing page, defects axe cannot see
# office/   docx and pptx with and without headings, alt text, title, language, table headers; LibreOffice PDF/UA and plain
#           PDF exports of them (veraPDF)
# epub/     EPUB 3 with schema.org accessibility metadata and one without (epubcheck, DAISY Ace)
# image/    PNG and JPEG with IPTC "Alt Text (Accessibility)" and "Extended Description" in XMP, and without (exiftool)
# svg/, captions/   accessible and inaccessible SVG; WebVTT captions, descriptions, chapters (no checker)
# Everything is built twice to check reproducibility; results in <dir>/expected.json.
import base64
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import xml.etree.ElementTree as ElementTree
import zipfile
import zlib
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from PIL import Image

root = Path(__file__).resolve().parent.parent
DEJAVU = Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')
CANARY = 'https://test-files.example/canary'
ZIP_TIME = (2026, 1, 1, 0, 0, 0)
EPOCH = '1767225600'
DIRS = ('pdf', 'html', 'office', 'epub', 'image', 'svg', 'captions')


def png(width, height, rgb_rows):
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    raw = b''.join(b'\0' + row for row in rgb_rows)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b''))


def square_rows(size=16):
    """Blue square with a white diagonal line."""
    return [b''.join(b'\xff\xff\xff' if x == y else b'\x1f\x4e\xb4' for x in range(size)) for y in range(size)]


SQUARE_PNG = png(16, 16, square_rows())
SQUARE_URI = 'data:image/png;base64,' + base64.b64encode(SQUARE_PNG).decode()
ALT = 'Blue square with a white diagonal line'


# ---------------------------------------------------------------- PDF

class Builder:
    def __init__(self):
        self.objects = []

    def reserve(self):
        self.objects.append(None)
        return len(self.objects)

    def set(self, number, body):
        self.objects[number - 1] = body.encode('latin-1') if isinstance(body, str) else body

    def add(self, body):
        number = self.reserve()
        self.set(number, body)
        return number

    def stream(self, data, extra=''):
        data = data.encode('latin-1') if isinstance(data, str) else data
        return self.add(f'<< /Length {len(data)} {extra}>>\nstream\n'.encode() + data + b'\nendstream')

    def output(self, catalog, version, info=None):
        out = f'%PDF-{version}\n'.encode() + b'%\xe2\xe3\xcf\xd3\n'
        offsets = []
        for number, body in enumerate(self.objects, 1):
            offsets.append(len(out))
            out += f'{number} 0 obj\n'.encode() + body + b'\nendobj\n'
        doc_id = hashlib.md5(out).hexdigest()
        xref = len(out)
        out += f'xref\n0 {len(self.objects) + 1}\n0000000000 65535 f \n'.encode()
        out += b''.join(f'{o:010d} 00000 n \n'.encode() for o in offsets)
        info_ref = f'/Info {info} 0 R ' if info else ''
        out += (f'trailer\n<< /Size {len(self.objects) + 1} /Root {catalog} 0 R {info_ref}/ID [<{doc_id}> <{doc_id}>] >>\n'
                f'startxref\n{xref}\n%%EOF\n').encode()
        return out


def pdf_string(value):
    return '(' + value.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)') + ')'


def embedded_font(b):
    """DejaVu Sans subset as a simple TrueType font with WinAnsiEncoding (ASCII)."""
    font = TTFont(DEJAVU, recalcTimestamp=False)
    options = subset.Options()
    options.name_IDs = ['*']
    options.notdef_outline = True
    options.hinting = False
    options.drop_tables += ['FFTM']
    subsetter = subset.Subsetter(options)
    subsetter.populate(text=''.join(chr(c) for c in range(32, 127)))
    subsetter.subset(font)
    buffer = io.BytesIO()
    font.save(buffer)
    data = buffer.getvalue()
    font = TTFont(io.BytesIO(data))
    scale = 1000 / font['head'].unitsPerEm
    cmap = font.getBestCmap()
    widths = ' '.join(str(round(font['hmtx'][cmap[c]][0] * scale)) for c in range(32, 127))
    head, os2 = font['head'], font['OS/2']
    bbox = ' '.join(str(round(v * scale)) for v in (head.xMin, head.yMin, head.xMax, head.yMax))
    name = '/TSTFIL+DejaVuSans'
    file_ref = b.stream(data, f'/Length1 {len(data)} ')
    descriptor = b.add(f'<< /Type /FontDescriptor /FontName {name} /Flags 32 /FontBBox [{bbox}] /ItalicAngle 0 '
                       f'/Ascent {round(os2.sTypoAscender * scale)} /Descent {round(os2.sTypoDescender * scale)} '
                       f'/CapHeight {round(getattr(os2, 'sCapHeight', os2.sTypoAscender) * scale)} /StemV 80 /FontFile2 {file_ref} 0 R >>')
    return b.add(f'<< /Type /Font /Subtype /TrueType /BaseFont {name} /FirstChar 32 /LastChar 126 /Widths [{widths}] '
                 f'/FontDescriptor {descriptor} 0 R /Encoding /WinAnsiEncoding >>')


def xmp(title, lang, ua):
    title_xml = f'<dc:title><rdf:Alt><rdf:li xml:lang="x-default">{title}</rdf:li></rdf:Alt></dc:title>' if title else ''
    lang_xml = f'<dc:language><rdf:Bag><rdf:li>{lang}</rdf:li></rdf:Bag></dc:language>' if lang else ''
    ua_xml = {0: '', 1: '<pdfuaid:part>1</pdfuaid:part>', 2: '<pdfuaid:part>2</pdfuaid:part><pdfuaid:rev>2024</pdfuaid:rev>'}[ua]
    return ('<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>\n<x:xmpmeta xmlns:x="adobe:ns:meta/">'
            '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:pdf="http://ns.adobe.com/pdf/1.3/" '
            'xmlns:pdfuaid="http://www.aiim.org/pdfua/ns/id/">'
            f'{title_xml}{lang_xml}<xmp:CreateDate>2026-01-01T00:00:00Z</xmp:CreateDate><xmp:ModifyDate>2026-01-01T00:00:00Z</xmp:ModifyDate>'
            f'<pdf:Producer>test_files</pdf:Producer>{ua_xml}</rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end="w"?>').encode()


PDF_TITLE = 'Accessibility test file'
PARAGRAPH = ('This page has a heading, a paragraph, a data table, a figure, a link and a form field, tagged for assistive '
             'technology. Each variant of this file breaks one requirement.')
TABLE = [['Format', 'Checker'], ['PDF', 'veraPDF'], ['HTML', 'axe-core']]


def accessible_pdf(tagged=True, lang='en', title=True, alt=ALT, heading2='H2', th=True, footer='artifact', embed=True,
                   link_contents=True, marked=True, ua=1, tooltip=True, reverse=False, tabs=True, suspects=False, figure_bbox=False):
    b = Builder()
    catalog, pages, page = b.reserve(), b.reserve(), b.reserve()
    font = embedded_font(b) if embed else b.add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
    image = b.stream(b''.join(square_rows()), '/Type /XObject /Subtype /Image /Width 16 /Height 16 /ColorSpace /DeviceRGB /BitsPerComponent 8 ')
    ops, structure, mcid = [], [], [0]

    def marked_content(tag, body):
        if not tagged:
            ops.extend(body)
            return None
        number = mcid[0]
        mcid[0] += 1
        ops.append(f'/{tag} << /MCID {number} >> BDC')
        ops.extend(body)
        ops.append('EMC')
        return number

    def text_block(x, y, size, value):
        return [f'BT /F1 {size} Tf {x} {y} Td {pdf_string(value)} Tj ET']

    y = 740
    structure.append(('H1', [marked_content('H1', text_block(60, y, 18, PDF_TITLE))], ''))
    y -= 30
    lines = textwrap.wrap(PARAGRAPH, 90)
    body = ['BT /F1 10 Tf 13 TL 60 %d Td' % y] + [f'{pdf_string(line)} \'' for line in lines] + ['ET']
    structure.append(('P', [marked_content('P', body)], ''))
    y -= 13 * len(lines) + 24
    structure.append((heading2, [marked_content(heading2, text_block(60, y, 14, 'Table'))], ''))
    y -= 22
    rows = []
    for row_number, row in enumerate(TABLE):
        cells = []
        for column, value in enumerate(row):
            tag = 'TH' if row_number == 0 and th else 'TD'
            attributes = '/A << /O /Table /Scope /Column >> ' if tag == 'TH' else ''
            cells.append((tag, [marked_content(tag, text_block(60 + 160 * column, y, 10, value))], attributes))
        rows.append(('TR', cells, ''))
        y -= 16
    structure.append(('Table', rows, ''))
    y -= 12
    structure.append((heading2, [marked_content(heading2, text_block(60, y, 14, 'Figure'))], ''))
    y -= 90
    figure_attributes = (f'/Alt {pdf_string(alt)} ' if alt else '') + ('/A << /O /Layout /BBox [60 %d 140 %d] >> ' % (y, y + 80) if figure_bbox else '')
    structure.append(('Figure', [marked_content('Figure', [f'q 80 0 0 80 60 {y} cm /Im1 Do Q'])], figure_attributes))
    y -= 24
    link_text = 'https://test-files.example/'
    before = marked_content('P', text_block(60, y, 10, 'More at'))
    link_mcid = marked_content('Link', text_block(105, y, 10, link_text))
    link_rect = f'104 {y - 3} {108 + len(link_text) * 5.6:.0f} {y + 10}'
    y -= 30
    label = marked_content('P', text_block(60, y, 10, 'Name:'))
    field_rect = f'100 {y - 4} 300 {y + 12}'
    footer_ops = text_block(300, 40, 9, 'Page 1')
    if footer == 'artifact' and tagged:
        ops.append('/Artifact << /Type /Pagination >> BDC')
        ops.extend(footer_ops)
        ops.append('EMC')
    else:
        ops.extend(footer_ops)
    content = b.stream('\n'.join(ops))

    annotation_link, widget = b.reserve(), b.reserve()
    appearance = b.stream('/Tx BMC EMC', '/Type /XObject /Subtype /Form /BBox [0 0 200 16] ')
    contents = f'/Contents {pdf_string("Link to test-files.example")} ' if link_contents else ''
    struct_parent = lambda n: f'/StructParent {n} ' if tagged else ''
    b.set(annotation_link, f'<< /Type /Annot /Subtype /Link /Rect [{link_rect}] /Border [0 0 0] /F 4 /P {page} 0 R '
                           f'/A << /S /URI /URI ({link_text}) >> {contents}{struct_parent(1)}>>')
    tu = f'/TU {pdf_string("Your name")} ' if tooltip else ''
    if ua == 2:
        tu += f'/Contents {pdf_string("Your name")} '
    b.set(widget, f'<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) {tu}/Rect [{field_rect}] /F 4 /P {page} 0 R '
                  f'/DA (/F1 10 Tf 0 g) /MK << /BC [0 0 0] >> /AP << /N {appearance} 0 R >> {struct_parent(2)}>>')

    page_extra, catalog_extra = '', ''
    namespace = ''
    if tagged:
        struct_root, document = b.reserve(), b.reserve()
        if ua == 2:
            namespace_ref = b.add('<< /Type /Namespace /NS (http://iso.org/pdf2/ssn) >>')
            namespace = f'/NS {namespace_ref} 0 R '
        parent_tree, link_element, form_element = {}, [None], [None]

        def element(tag, kids, attributes, parent):
            number = b.reserve()
            refs = []
            for kid in kids:
                if isinstance(kid, int):
                    refs.append(str(kid))
                    parent_tree[kid] = number
                else:
                    refs.append(f'{element(*kid, number)} 0 R')
            b.set(number, f'<< /Type /StructElem /S /{tag} /P {parent} 0 R /Pg {page} 0 R /K [{" ".join(refs)}] {attributes}{namespace}>>')
            return number

        kids = [element(tag, kid_list, attributes, document) for tag, kid_list, attributes in structure]
        paragraph = b.reserve()
        link_element[0] = b.reserve()
        parent_tree[before] = paragraph
        parent_tree[link_mcid] = link_element[0]
        b.set(link_element[0], f'<< /Type /StructElem /S /Link /P {paragraph} 0 R /Pg {page} 0 R '
                               f'/K [{link_mcid} << /Type /OBJR /Obj {annotation_link} 0 R >>] {namespace}>>')
        b.set(paragraph, f'<< /Type /StructElem /S /P /P {document} 0 R /Pg {page} 0 R /K [{before} {link_element[0]} 0 R] {namespace}>>')
        label_element = b.add(f'<< /Type /StructElem /S /P /P {document} 0 R /Pg {page} 0 R /K [{label}] {namespace}>>')
        parent_tree[label] = label_element
        form_element[0] = b.add(f'<< /Type /StructElem /S /Form /P {document} 0 R /Pg {page} 0 R '
                                f'/K [<< /Type /OBJR /Obj {widget} 0 R >>] {namespace}>>')
        kids += [paragraph, label_element, form_element[0]]
        if reverse:
            kids.reverse()
        b.set(document, f'<< /Type /StructElem /S /Document /P {struct_root} 0 R /K [{" ".join(f"{k} 0 R" for k in kids)}] {namespace}>>')
        page_refs = ' '.join(f'{parent_tree[n]} 0 R' for n in range(mcid[0]))
        namespaces = f'/Namespaces [{namespace.split()[1]} 0 R] ' if ua == 2 else ''
        b.set(struct_root, f'<< /Type /StructTreeRoot /K [{document} 0 R] /ParentTree << /Nums [0 [{page_refs}] 1 {link_element[0]} 0 R '
                           f'2 {form_element[0]} 0 R] >> /ParentTreeNextKey 3 {namespaces}>>')
        page_extra = '/StructParents 0 ' + ('/Tabs /S ' if tabs else '')
        catalog_extra = (f'/MarkInfo << /Marked {"true" if marked else "false"}{" /Suspects true" if suspects else ""} >> '
                         f'/StructTreeRoot {struct_root} 0 R ')
    if title:
        catalog_extra += '/ViewerPreferences << /DisplayDocTitle true >> '
    if lang:
        catalog_extra += f'/Lang ({lang}) '
    metadata = b.stream(xmp(PDF_TITLE if title else None, lang, ua if tagged else 0), '/Type /Metadata /Subtype /XML ')
    b.set(page, f'<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> '
                f'/XObject << /Im1 {image} 0 R >> >> /Contents {content} 0 R /Annots [{annotation_link} 0 R {widget} 0 R] {page_extra}>>')
    b.set(pages, f'<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>')
    b.set(catalog, f'<< /Type /Catalog /Pages {pages} 0 R /Metadata {metadata} 0 R /AcroForm << /Fields [{widget} 0 R] '
                   f'/DA (/F1 10 Tf 0 g) /DR << /Font << /F1 {font} 0 R >> >> >> {catalog_extra}>>')
    info = None
    if ua != 2:
        info = b.add(f'<< {"/Title " + pdf_string(PDF_TITLE) + " " if title else ""}/Producer (test_files) '
                     '/CreationDate (D:20260101000000Z) /ModDate (D:20260101000000Z) >>')
    return b.output(catalog, '2.0' if ua == 2 else '1.7', info)


PDF_VARIANTS = {
    'ua1_pass.pdf': {},
    'untagged.pdf': {'tagged': False},
    'ua1_no_lang.pdf': {'lang': None},
    'ua1_no_title.pdf': {'title': False},
    'ua1_figure_no_alt.pdf': {'alt': None},
    'ua1_heading_skip_h1_h3.pdf': {'heading2': 'H3'},
    'ua1_table_no_header_cells.pdf': {'th': False},
    'ua1_footer_not_artifact.pdf': {'footer': 'untagged'},
    'ua1_font_not_embedded.pdf': {'embed': False},
    'ua1_link_no_contents.pdf': {'link_contents': False},
    'ua1_markinfo_marked_false.pdf': {'marked': False},
    'ua1_markinfo_suspects_true.pdf': {'suspects': True},
    'ua1_no_pdfuaid.pdf': {'ua': 0},
    'ua1_field_no_tooltip.pdf': {'tooltip': False},
    'ua1_no_tabs_s.pdf': {'tabs': False},
    'ua1_reading_order_reversed.pdf': {'reverse': True},
    'ua2_pdf20.pdf': {'ua': 2, 'figure_bbox': True},
}


def build_pdf(out):
    for name, options in PDF_VARIANTS.items():
        (out / 'pdf' / name).write_bytes(accessible_pdf(**options))


# ---------------------------------------------------------------- HTML

def page(body, title='Accessibility test page', lang=' lang="en"', head='', main=True, h1=True, html_extra='', body_extra=''):
    heading = f'<h1>{title}</h1>\n' if h1 else ''
    content = f'<main>\n{heading}{body}\n</main>' if main else f'{heading}{body}'
    title_tag = f'<title>{title}</title>' if title else ''
    return (f'<!DOCTYPE html>\n<html{lang}{html_extra}>\n<head>\n<meta charset="utf-8">\n'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">\n{title_tag}\n{head}</head>\n'
            f'<body{body_extra}>\n{content}\n</body>\n</html>\n')


IMG = f'<img src="{SQUARE_URI}" width="16" height="16"'
LONG = '<p>' + 'Scrollable content. ' * 60 + '</p>'
GOOD = page(f'''<p><a href="#content" class="skip">Skip to content</a></p>
<nav aria-label="Primary"><ul><li><a href="https://test-files.example/">Home</a></li><li><a href="https://test-files.example/about">About</a></li></ul></nav>
<section id="content" aria-labelledby="table-heading">
<h2 id="table-heading">Checkers</h2>
<table><caption>Formats and their checkers</caption>
<tr><th scope="col">Format</th><th scope="col">Checker</th></tr>
<tr><td>PDF</td><td>veraPDF</td></tr><tr><td>HTML</td><td>axe-core</td></tr></table>
<h2>Figure</h2>
<figure>{IMG} alt="{ALT}"><figcaption>The test square.</figcaption></figure>
<h2>Form</h2>
<form><label for="name">Name</label> <input id="name" name="name" type="text" autocomplete="name">
<label for="email">Email</label> <input id="email" name="email" type="email" autocomplete="email">
<button type="submit">Send</button></form>
</section>''', head='<style>body{font:16px/1.5 sans-serif;color:#111;background:#fff} a{color:#0645ad}</style>\n')

# name: (intended axe rule or None when axe cannot detect it, html)
HTML_CASES = {
    'pass': (None, GOOD),
    'image_alt_missing': ('image-alt', page(f'{IMG}>')),
    'image_alt_redundant': ('image-redundant-alt', page(f'<button type="button">Search {IMG} alt="Search"></button>')),
    'input_image_no_alt': ('input-image-alt', page(f'<form><input type="image" src="{SQUARE_URI}"></form>')),
    'area_no_alt': ('area-alt', page(f'{IMG} alt="Map" usemap="#map"><map name="map"><area shape="rect" coords="0,0,8,8" href="https://test-files.example/a"></map>')),
    'object_no_alt': ('object-alt', page(f'<object data="{SQUARE_URI}" type="image/png" width="16" height="16"></object>')),
    'svg_role_img_no_name': ('svg-img-alt', page('<svg role="img" width="16" height="16"><rect width="16" height="16" fill="#1f4eb4"/></svg>')),
    'role_img_no_name': ('role-img-alt', page('<div role="img" style="width:16px;height:16px;background:#1f4eb4"></div>')),
    'server_side_image_map': ('server-side-image-map', page(f'<a href="https://test-files.example/map">{IMG} alt="Map" ismap></a>')),
    'link_no_name': ('link-name', page(f'<a href="https://test-files.example/">{IMG} alt=""></a>')),
    'button_no_name': ('button-name', page(f'<button type="button">{IMG} alt=""></button>')),
    'input_button_no_name': ('input-button-name', page('<form><input type="button"></form>')),
    'summary_no_name': ('summary-name', page('<details><summary></summary><p>Details</p></details>')),
    'input_no_label': ('label', page('<form><input type="text" name="q"></form>')),
    'select_no_label': ('select-name', page('<form><select name="s"><option>A</option></select></form>')),
    'label_title_only': ('label-title-only', page('<form><input type="text" title="Name"></form>')),
    'form_field_multiple_labels': ('form-field-multiple-labels', page('<form><label for="a">First</label><label for="a">Second</label><input id="a"></form>')),
    'autocomplete_invalid': ('autocomplete-valid', page('<form><label>Email <input type="email" autocomplete="e-mail-address"></label></form>')),
    'label_content_name_mismatch': ('label-content-name-mismatch', page('<button type="button" aria-label="Close dialog">Submit</button>')),
    'color_contrast_low': ('color-contrast', page('<p style="color:#aaa;background:#fff">Light grey text on white, 2.3:1.</p>')),
    'color_contrast_aaa_only': ('color-contrast-enhanced', page('<p style="color:#767676;background:#fff">4.54:1 passes AA, fails AAA.</p>')),
    'link_in_text_block': ('link-in-text-block', page('<p style="color:#000">Text with <a href="https://test-files.example/" style="color:#222;text-decoration:none">a link</a> that blends in.</p>')),
    'html_lang_missing': ('html-has-lang', page('<p>No lang attribute.</p>', lang='')),
    'html_lang_invalid': ('html-lang-valid', page('<p>lang="english".</p>', lang=' lang="english"')),
    'html_xml_lang_mismatch': ('html-xml-lang-mismatch', page('<p>lang en, xml:lang fr.</p>', html_extra=' xml:lang="fr"')),
    'element_lang_invalid': ('valid-lang', page('<p lang="qqqqq-zz">Invalid language on an element.</p>')),
    'document_title_missing': ('document-title', page('<p>No title element.</p>', title='')),
    'heading_order_skip': ('heading-order', page('<h3>Skipped h2</h3><p>Text.</p>')),
    'empty_heading': ('empty-heading', page('<h2></h2><p>Text.</p>')),
    'page_no_h1': ('page-has-heading-one', page('<h2>Only h2</h2>', h1=False)),
    'p_as_heading': ('p-as-heading', page('<p style="font-weight:bold;font-size:1.6em">Section title</p><p>Paragraph text that follows the fake heading.</p><p>More text.</p>')),
    'no_main_landmark': ('landmark-one-main', page('<p>No main element.</p>', main=False)),
    'two_main_landmarks': ('landmark-no-duplicate-main', page('<p>First main.</p>').replace('</body>', '<main><p>Second main.</p></main>\n</body>')),
    'banner_inside_main': ('landmark-banner-is-top-level', page('<div role="banner">Banner inside main</div>')),
    'content_outside_landmarks': ('region', page('<p>Inside main.</p>').replace('</main>', '</main>\n<p>Outside every landmark.</p>')),
    'skip_link_target_hidden': (None, page('<p>Text.</p><div id="content" style="display:none">Hidden target</div>').replace('<main>', '<a href="#content">Skip to content</a>\n<main>')),
    'aria_attr_misspelled': ('aria-valid-attr', page('<div aria-labeledby="x">Misspelled aria-labelledby</div><span id="x">x</span>')),
    'aria_attr_bad_value': ('aria-valid-attr-value', page('<button type="button" aria-expanded="maybe">Menu</button>')),
    'aria_required_attr_missing': ('aria-required-attr', page('<div role="checkbox" tabindex="0">Accept</div>')),
    'aria_required_children': ('aria-required-children', page('<div role="list"><div>Item</div></div>')),
    'aria_required_parent': ('aria-required-parent', page('<div role="listitem">Orphan item</div>')),
    'aria_hidden_focusable': ('aria-hidden-focus', page('<div aria-hidden="true"><a href="https://test-files.example/">Hidden link</a></div>')),
    'aria_hidden_body': ('aria-hidden-body', page('<p>Body is aria-hidden.</p>', body_extra=' aria-hidden="true"')),
    'aria_role_invalid': ('aria-roles', page('<div role="buton">Misspelled role</div>')),
    'aria_role_not_allowed': ('aria-allowed-role', page('<ul role="button"><li>List as button</li></ul>')),
    'aria_prohibited_attr': ('aria-prohibited-attr', page('<div aria-label="Box">Plain div with aria-label</div>')),
    'aria_command_no_name': ('aria-command-name', page('<div role="button" tabindex="0"></div>')),
    'aria_toggle_no_name': ('aria-toggle-field-name', page('<div role="switch" aria-checked="false" tabindex="0"></div>')),
    'aria_dialog_no_name': ('aria-dialog-name', page('<div role="dialog"><p>Dialog without a name</p></div>')),
    'presentation_role_conflict': ('presentation-role-conflict', page(f'{IMG} alt="" role="presentation" tabindex="0">')),
    'nested_interactive': ('nested-interactive', page('<button type="button"><a href="https://test-files.example/">Link</a> inside a button</button>')),
    'tabindex_positive': ('tabindex', page('<a href="https://test-files.example/" tabindex="5">Jumps the queue</a>')),
    'scrollable_region_not_focusable': ('scrollable-region-focusable', page(f'<div style="height:60px;overflow:auto">{LONG}</div>')),
    'meta_viewport_no_zoom': ('meta-viewport', page('<p>Zoom disabled.</p>').replace('initial-scale=1', 'initial-scale=1, maximum-scale=1, user-scalable=no')),
    'meta_refresh_timed': ('meta-refresh', page('<p>Refreshes after 20 s.</p>', head='<meta http-equiv="refresh" content="20">\n')),
    'iframe_no_title': ('frame-title', page('<iframe srcdoc="&lt;p&gt;Frame&lt;/p&gt;"></iframe>')),
    'iframe_titles_duplicate': ('frame-title-unique', page('<iframe title="Frame" srcdoc="&lt;p&gt;A&lt;/p&gt;"></iframe><iframe title="Frame" srcdoc="&lt;p&gt;B&lt;/p&gt;"></iframe>')),
    'table_th_no_data_cells': ('th-has-data-cells', page('<table><tr><th>Lonely</th><th>Headers</th></tr><tr><th>Only</th><th>Headers</th></tr></table>')),
    'table_headers_attr_bad': ('td-headers-attr', page('<table><tr><th id="h">Head</th><th>Other</th></tr><tr><td headers="missing">1</td><td>2</td></tr></table>')),
    'table_header_empty': ('empty-table-header', page('<table><tr><th></th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>')),
    'list_invalid_children': ('list', page('<ul><div>Not a list item</div></ul>')),
    'listitem_orphan': ('listitem', page('<li>Orphan li</li>')),
    'definition_list_invalid': ('definition-list', page('<dl><p>Paragraph in dl</p></dl>')),
    'dlitem_orphan': ('dlitem', page('<dt>Term outside dl</dt>')),
    'duplicate_id_aria': ('duplicate-id-aria', page('<span id="d">First</span><span id="d">Second</span><input aria-labelledby="d">')),
    'accesskeys_duplicate': ('accesskeys', page('<a href="https://test-files.example/a" accesskey="s">A</a> <a href="https://test-files.example/b" accesskey="s">B</a>')),
    'marquee': ('marquee', page('<marquee>Moving text</marquee>')),
    'blink': ('blink', page('<blink>Blinking text</blink>')),
    'video_no_captions': ('video-caption', page('<video src="clip.webm" controls></video>')),
    'audio_autoplay': ('no-autoplay-audio', page('<audio src="clip.ogg" autoplay></audio>')),
    'target_size_small': ('target-size', page('<button type="button" aria-label="One" style="width:10px;height:10px;padding:0;margin:0"></button><button type="button" aria-label="Two" style="width:10px;height:10px;padding:0;margin:0"></button>')),
    'inline_spacing_important': ('avoid-inline-spacing', page('<p style="letter-spacing:0.05em !important">Spacing users cannot override.</p>')),
    'identical_links_different_targets': ('identical-links-same-purpose', page('<a href="https://test-files.example/a">Read more</a> <a href="https://test-files.example/b">Read more</a>')),
    'alt_is_filename': (None, page(f'{IMG} alt="IMG_0001.jpg">')),
    'placeholder_as_label': (None, page('<form><input type="text" placeholder="Name"></form>')),
    'focus_outline_removed': (None, page('<p><a href="https://test-files.example/">Link without focus indicator</a></p>', head='<style>*:focus{outline:none}</style>\n')),
    'keyboard_trap': (None, page('<p><input aria-label="Trapped" id="t"> <a href="https://test-files.example/">Unreachable</a></p>'
                                 '<script>document.getElementById("t").addEventListener("keydown",e=>{if(e.key==="Tab")e.preventDefault()})</script>')),
    'color_only_meaning': (None, page('<form><label for="p">Password</label> <input id="p" type="password" style="border:2px solid #d00"></form><p>Fields in red are wrong.</p>')),
    'animation_ignores_reduced_motion': (None, page('<p class="spin">Spinning forever</p>', head='<style>.spin{display:inline-block;animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}</style>\n')),
    'reading_order_css_reversed': (None, page('<div style="display:flex;flex-direction:column-reverse"><p>Step 1: read this first.</p><p>Step 2: then this.</p></div>')),
    'link_text_click_here': (None, page('<p>For the report <a href="https://test-files.example/report">click here</a>.</p>')),
    'captions_track_wrong_language': (None, page('<video src="clip.webm" controls><track kind="captions" srclang="en" label="English" src="../captions/captions_sdh_en.vtt" default></video>', lang=' lang="nb"')),
}


def build_html(out):
    for name, (_, html) in HTML_CASES.items():
        (out / 'html' / f'{name}.html').write_text(html)


# ---------------------------------------------------------------- office

def fixed_zip(path):
    """Rewrite a zip (docx, pptx, epub) with fixed timestamps and order kept."""
    with zipfile.ZipFile(path) as source:
        entries = [(info, source.read(info)) for info in source.infolist()]
    with zipfile.ZipFile(path, 'w') as target:
        for info, data in entries:
            fixed = zipfile.ZipInfo(info.filename, ZIP_TIME)
            fixed.compress_type = zipfile.ZIP_STORED if info.filename == 'mimetype' else zipfile.ZIP_DEFLATED
            target.writestr(fixed, data)


def set_core(properties, title):
    from datetime import datetime, timezone
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    properties.created = properties.modified = stamp
    properties.last_printed = stamp
    properties.revision = 1
    properties.author = properties.last_modified_by = 'test_files'
    properties.title = title or ''
    properties.language = ''


def build_docx(path, good):
    import docx
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor
    document = docx.Document()
    set_core(document.core_properties, 'Accessibility test document' if good else None)
    if good:
        language = OxmlElement('w:lang')
        language.set(qn('w:val'), 'en-US')
        document.styles['Normal'].element.get_or_add_rPr().append(language)
        document.add_heading('Accessibility test document', 1)
        document.add_paragraph(PARAGRAPH)
        document.add_heading('Table', 2)
    else:
        run = document.add_paragraph().add_run('Accessibility test document')
        run.bold, run.font.size = True, Pt(20)
        grey = document.add_paragraph().add_run(PARAGRAPH)
        grey.font.color.rgb = RGBColor(0xBB, 0xBB, 0xBB)
        document.add_paragraph().add_run('Table').bold = True
    table = document.add_table(rows=len(TABLE), cols=2)
    table.style = 'Table Grid'
    for row, values in zip(table.rows, TABLE):
        for cell, value in zip(row.cells, values):
            cell.text = value
    if good:
        header = OxmlElement('w:tblHeader')
        header.set(qn('w:val'), 'true')
        table.rows[0]._tr.get_or_add_trPr().append(header)
        document.add_heading('Figure', 2)
    else:
        document.add_paragraph().add_run('Figure').bold = True
    picture = document.add_paragraph().add_run().add_picture(io.BytesIO(SQUARE_PNG))
    picture._inline.docPr.set('descr', ALT if good else '')
    picture._inline.docPr.set('name', 'square.png' if not good else 'Square')
    document.add_paragraph('More at https://test-files.example/' if good else 'Click here for more.')
    document.save(path)
    fixed_zip(path)


def build_pptx(path, good):
    import pptx
    from pptx.util import Inches, Pt
    presentation = pptx.Presentation()
    set_core(presentation.core_properties, 'Accessibility test slides' if good else None)
    for number in (1, 2):
        if good:
            slide = presentation.slides.add_slide(presentation.slide_layouts[5])
            slide.shapes.title.text = f'Slide {number}: {"Overview" if number == 1 else "Figure"}'
        else:
            slide = presentation.slides.add_slide(presentation.slide_layouts[6])
            box = slide.shapes.add_textbox(Inches(1), Inches(0.5), Inches(8), Inches(1))
            box.text_frame.text = f'Slide {number}'
            box.text_frame.paragraphs[0].runs[0].font.size = Pt(40)
        body = slide.shapes.add_textbox(Inches(1), Inches(2), Inches(8), Inches(1))
        body.text_frame.text = PARAGRAPH if number == 1 else 'The square below.'
        if number == 2:
            picture = slide.shapes.add_picture(io.BytesIO(SQUARE_PNG), Inches(1), Inches(3), Inches(2), Inches(2))
            picture._element.nvPicPr.cNvPr.set('descr', ALT if good else '')
    presentation.save(path)
    fixed_zip(path)


def libreoffice(source, target_dir, filter_name, ua):
    options = '{"UseTaggedPDF":{"type":"boolean","value":"true"},"PDFUACompliance":{"type":"boolean","value":"true"}}' if ua else ''
    target = f'pdf:{filter_name}:{options}' if ua else 'pdf'
    profile = Path(tempfile.mkdtemp())
    subprocess.run(['soffice', f'-env:UserInstallation=file://{profile}', '--headless', '--convert-to', target, '--outdir', str(target_dir), str(source)],
                   check=True, capture_output=True, env={**os.environ, 'SOURCE_DATE_EPOCH': EPOCH, 'HOME': str(profile)})
    shutil.rmtree(profile)
    return target_dir / (source.stem + '.pdf')


def build_office(out):
    office = out / 'office'
    exports = Path(tempfile.mkdtemp())
    for good in (True, False):
        label = 'good' if good else 'bad'
        docx_path, pptx_path = office / f'document_{label}.docx', office / f'slides_{label}.pptx'
        build_docx(docx_path, good)
        build_pptx(pptx_path, good)
        for source, filter_name in ((docx_path, 'writer_pdf_Export'), (pptx_path, 'impress_pdf_Export')):
            for ua in (True, False):
                exported = libreoffice(source, exports, filter_name, ua)
                exported.rename(office / f'{source.stem}_libreoffice_{"pdfua" if ua else "untagged"}.pdf')
    shutil.rmtree(exports)


# ---------------------------------------------------------------- EPUB

def build_epub(path, good):
    lang = ' lang="en" xml:lang="en"' if good else ''
    metadata = '''<meta property="schema:accessMode">textual</meta>
    <meta property="schema:accessMode">visual</meta>
    <meta property="schema:accessModeSufficient">textual</meta>
    <meta property="schema:accessibilityFeature">alternativeText</meta>
    <meta property="schema:accessibilityFeature">structuralNavigation</meta>
    <meta property="schema:accessibilityFeature">tableOfContents</meta>
    <meta property="schema:accessibilityFeature">readingOrder</meta>
    <meta property="schema:accessibilityHazard">none</meta>
    <meta property="schema:accessibilitySummary">Headings, alternative text and a table of contents; no hazards.</meta>
    <meta property="dcterms:conformsTo">EPUB Accessibility 1.1 - WCAG 2.2 Level AA</meta>
    <meta property="a11y:certifiedBy">test_files</meta>
    <dc:source id="print">urn:uuid:3c1d6f0e-2a4b-4c5d-8e9f-0a1b2c3d4e5f</dc:source>
    <meta refines="#print" property="source-of">pagination</meta>
    ''' if good else ''
    opf = f'''<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid"{' xml:lang="en"' if good else ''}>
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="uid">urn:uuid:{'0b6c5c4e-5b1c-4d6e-9a8f-1a2b3c4d5e6f' if good else '9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a'}</dc:identifier>
    <dc:title>Accessibility test book{'' if good else ' (inaccessible)'}</dc:title>
    <dc:language>en</dc:language>
    <meta property="dcterms:modified">2026-01-01T00:00:00Z</meta>
    {metadata}</metadata>
  <manifest>
    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
    <item id="chapter" href="chapter.xhtml" media-type="application/xhtml+xml"/>
    <item id="square" href="square.png" media-type="image/png"/>
  </manifest>
  <spine><itemref idref="chapter"/></spine>
</package>
'''
    nav = f'''<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"{lang}>
<head><title>Contents</title></head>
<body>
<nav epub:type="toc"{' role="doc-toc"' if good else ''} id="toc"><h1>Contents</h1><ol><li><a href="chapter.xhtml">Chapter 1</a></li></ol></nav>
{'<nav epub:type="landmarks" hidden=""><ol><li><a epub:type="bodymatter" href="chapter.xhtml">Start</a></li></ol></nav>' if good else ''}
{'<nav epub:type="page-list" role="doc-pagelist" hidden=""><ol><li><a href="chapter.xhtml#page1">1</a></li></ol></nav>' if good else ''}
</body>
</html>
'''
    heading = '<h1>Chapter 1</h1>' if good else '<p><b>Chapter 1</b></p>'
    image_alt = f' alt="{ALT}"' if good else ''
    sub = '<h2>Table</h2>' if good else '<h4>Table</h4>'
    header_row = '<tr><th scope="col">Format</th><th scope="col">Checker</th></tr>' if good else '<tr><td>Format</td><td>Checker</td></tr>'
    chapter = f'''<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"{lang}>
<head><title>Chapter 1</title></head>
<body>
<section epub:type="chapter" role="doc-chapter">
<span epub:type="pagebreak" role="doc-pagebreak" id="page1" aria-label="1"></span>
{heading}
<p>{PARAGRAPH}</p>
{sub}
<table>{header_row}<tr><td>EPUB</td><td>Ace</td></tr></table>
<p><img src="square.png"{image_alt}/></p>
{'' if good else '<p style="color:#bbbbbb">Light grey text.</p>'}
</section>
</body>
</html>
'''
    container = ('<?xml version="1.0" encoding="UTF-8"?>\n<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
                 '<rootfiles><rootfile full-path="OEBPS/package.opf" media-type="application/oebps-package+xml"/></rootfiles></container>\n')
    with zipfile.ZipFile(path, 'w') as epub:
        for name, data in (('mimetype', 'application/epub+zip'), ('META-INF/container.xml', container), ('OEBPS/package.opf', opf),
                           ('OEBPS/nav.xhtml', nav), ('OEBPS/chapter.xhtml', chapter), ('OEBPS/square.png', SQUARE_PNG)):
            info = zipfile.ZipInfo(name, ZIP_TIME)
            info.compress_type = zipfile.ZIP_STORED if name == 'mimetype' else zipfile.ZIP_DEFLATED
            epub.writestr(info, data)


def build_epubs(out):
    build_epub(out / 'epub' / 'accessible.epub', True)
    build_epub(out / 'epub' / 'inaccessible.epub', False)


# ---------------------------------------------------------------- images

def image_xmp(alt_text, extended):
    alt = f'<Iptc4xmpCore:AltTextAccessibility><rdf:Alt><rdf:li xml:lang="x-default">{alt_text}</rdf:li></rdf:Alt></Iptc4xmpCore:AltTextAccessibility>' if alt_text else ''
    ext = f'<Iptc4xmpCore:ExtDescrAccessibility><rdf:Alt><rdf:li xml:lang="x-default">{extended}</rdf:li></rdf:Alt></Iptc4xmpCore:ExtDescrAccessibility>' if extended else ''
    return ('<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
            'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" '
            'xmlns:Iptc4xmpCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/" xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f'<dc:description><rdf:Alt><rdf:li xml:lang="x-default">Caption, not alt text</rdf:li></rdf:Alt></dc:description>{alt}{ext}'
            '</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>').encode()


def png_with_xmp(packet):
    data = SQUARE_PNG
    chunk_data = b'XML:com.adobe.xmp\0\0\0\0\0' + packet
    chunk = struct.pack('>I', len(chunk_data)) + b'iTXt' + chunk_data + struct.pack('>I', zlib.crc32(b'iTXt' + chunk_data))
    end = data.index(b'IDAT') - 4
    return data[:end] + chunk + data[end:]


def jpeg_with_xmp(packet):
    buffer = io.BytesIO()
    Image.frombytes('RGB', (16, 16), b''.join(square_rows())).resize((64, 64), Image.NEAREST).save(buffer, 'JPEG', quality=90)
    data = buffer.getvalue()
    if packet is None:
        return data
    payload = b'http://ns.adobe.com/xap/1.0/\0' + packet
    return data[:2] + b'\xff\xe1' + struct.pack('>H', len(payload) + 2) + payload + data[2:]


IMAGE_TEXT = (ALT, 'A 16 by 16 pixel square filled with blue (#1F4EB4), crossed by a one-pixel white line from the top left to the bottom right corner.')


def build_images(out):
    image = out / 'image'
    (image / 'png_iptc_alt_text_and_extended_description.png').write_bytes(png_with_xmp(image_xmp(*IMAGE_TEXT)))
    (image / 'png_caption_only_no_alt_text.png').write_bytes(png_with_xmp(image_xmp(None, None)))
    (image / 'jpeg_iptc_alt_text_and_extended_description.jpg').write_bytes(jpeg_with_xmp(image_xmp(*IMAGE_TEXT)))
    (image / 'jpeg_no_metadata.jpg').write_bytes(jpeg_with_xmp(None))
    (image / 'jpeg_alt_text_too_long_400_chars.jpg').write_bytes(jpeg_with_xmp(image_xmp('A blue square. ' * 27, None)))


# ---------------------------------------------------------------- SVG and captions

SVG_FILES = {
    'accessible.svg': f'''<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="title desc" viewBox="0 0 16 16" width="64" height="64">
<title id="title">{ALT}</title>
<desc id="desc">{IMAGE_TEXT[1]}</desc>
<rect width="16" height="16" fill="#1f4eb4"/><line x1="0" y1="0" x2="16" y2="16" stroke="#fff"/>
</svg>
''',
    'no_title_no_role.svg': '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="64" height="64">
<rect width="16" height="16" fill="#1f4eb4"/><line x1="0" y1="0" x2="16" y2="16" stroke="#fff"/>
</svg>
''',
    'text_as_paths_no_text.svg': '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 12" width="160" height="48">
<path d="M1 1h6M4 1v10M9 1v10h5M9 6h4M9 1h5M17 1h5v5h-5v5h5M24 1h6M27 1v10" fill="none" stroke="#000"/>
</svg>
''',
    'decorative_aria_hidden.svg': '''<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" focusable="false" viewBox="0 0 16 16" width="16" height="16">
<circle cx="8" cy="8" r="6" fill="#bbb"/>
</svg>
''',
    'chart_with_data_table_desc.svg': '''<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="t d" viewBox="0 0 100 60" width="300" height="180">
<title id="t">Files per checker</title>
<desc id="d">Bar chart. veraPDF: 17 files. axe-core: 80 files. Ace: 2 files.</desc>
<rect x="10" y="43" width="20" height="17" fill="#1f4eb4"/><rect x="40" y="0" width="20" height="60" fill="#1f4eb4"/>
<rect x="70" y="58" width="20" height="2" fill="#1f4eb4"/>
</svg>
''',
    'low_contrast_text.svg': '''<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Warning text" viewBox="0 0 120 20" width="360" height="60">
<rect width="120" height="20" fill="#fff"/><text x="4" y="14" font-size="10" fill="#ccc">Light grey warning text</text>
</svg>
''',
}

CAPTION_FILES = {
    'captions_sdh_en.vtt': '''WEBVTT
Kind: captions
Language: en

00:00:00.000 --> 00:00:02.500
[upbeat music]

00:00:02.500 --> 00:00:05.000
<v Jane>Welcome to the test files.</v>

00:00:05.000 --> 00:00:08.000 line:0 position:50% align:center
<v John>[whispering] Every file breaks one rule.</v>

00:00:08.000 --> 00:00:10.000
[door slams]
''',
    'descriptions_en.vtt': '''WEBVTT
Kind: descriptions
Language: en

00:00:00.000 --> 00:00:03.000
A blue square with a white diagonal line fills the screen.

00:00:05.000 --> 00:00:07.000
Jane points at the square.
''',
    'chapters_en.vtt': '''WEBVTT
Kind: chapters

00:00:00.000 --> 00:00:05.000
Introduction

00:00:05.000 --> 00:00:10.000
The rules
''',
    'captions_too_fast_overlapping.vtt': '''WEBVTT

00:00:00.000 --> 00:00:01.000
This caption has far too much text to read in one second, roughly ninety characters of it.

00:00:00.500 --> 00:00:02.000
Overlaps the previous cue and has no speaker identification.

00:00:02.000 --> 00:00:02.100
Flash.
''',
    'captions_sdh_en.srt': '''1
00:00:00,000 --> 00:00:02,500
[upbeat music]

2
00:00:02,500 --> 00:00:05,000
JANE: Welcome to the test files.

3
00:00:05,000 --> 00:00:08,000
JOHN: [whispering] Every file breaks one rule.
''',
    'captions_ttml_imsc1.ttml': '''<?xml version="1.0" encoding="UTF-8"?>
<tt xmlns="http://www.w3.org/ns/ttml" xmlns:ttp="http://www.w3.org/ns/ttml#parameter" xmlns:tts="http://www.w3.org/ns/ttml#styling"
    ttp:profile="http://www.w3.org/ns/ttml/profile/imsc1/text" xml:lang="en">
  <head><styling><style xml:id="s" tts:color="white" tts:backgroundColor="black"/></styling></head>
  <body><div>
    <p begin="00:00:00.000" end="00:00:02.500" style="s">[upbeat music]</p>
    <p begin="00:00:02.500" end="00:00:05.000" style="s">JANE: Welcome to the test files.</p>
  </div></body>
</tt>
''',
}


def build_text_files(out):
    for name, content in SVG_FILES.items():
        (out / 'svg' / name).write_text(content)
    for name, content in CAPTION_FILES.items():
        (out / 'captions' / name).write_text(content)


# ---------------------------------------------------------------- checks

# The CLI bundles no WCAG profiles: the Containerfile fetches it from veraPDF-validation-profiles at the same tag.
VERAPDF_PROFILES = {'wcag2m': '/opt/verapdf-profiles/WCAG-2-2-Machine.xml'}


def verapdf(paths, flavour):
    select = ['--profile', VERAPDF_PROFILES[flavour]] if flavour in VERAPDF_PROFILES else ['--flavour', flavour]
    result = subprocess.run(['java', '-cp', '/opt/verapdf/*', 'org.verapdf.apps.GreenfieldCliWrapper', *select, '--format', 'mrr',
                             '--maxfailuresdisplayed', '1', *map(str, paths)], capture_output=True, text=True)
    if not result.stdout.strip():
        return {str(path): {'error': result.stderr.strip().splitlines()[-1:]} for path in paths}
    if not result.stdout.lstrip().startswith('<'):
        sys.exit(f'veraPDF --flavour {flavour} gave no report:\n{result.stdout[-2000:]}\n{result.stderr[-2000:]}')
    report = ElementTree.fromstring(result.stdout)
    results = {}
    for job in report.iter('job'):
        name = job.findtext('item/name')
        validation = job.find('validationReport')
        if validation is None:
            results[name] = {'error': (job.findtext('taskException/exceptionMessage') or 'no validation report')[:300]}
            continue
        failed = [f'{rule.get("clause")}-{rule.get("testNumber")} ({rule.get("failedChecks")}x): {" ".join((rule.findtext("description") or "").split())[:160]}'
                  for rule in validation.iter('rule') if rule.get('status') == 'failed']
        results[name] = {'compliant': validation.get('isCompliant') == 'true', 'profile': validation.get('profileName'), 'failed rules': failed}
    return results


def check_pdfs(paths):
    by_flavour = {flavour: verapdf(paths, flavour) for flavour in ('ua1', 'ua2', 'wcag2m')}
    return {path.name: {flavour: results.get(str(path), {'error': 'missing from report'}) for flavour, results in by_flavour.items()}
            for path in paths}


def check_html(paths):
    result = subprocess.run(['node', str(root / '_script' / 'axe.mjs'), *map(str, paths)], capture_output=True, text=True)
    if result.returncode:
        sys.exit(f'axe.mjs failed:\n{result.stderr[-3000:]}')
    found = json.loads(result.stdout)
    report = {}
    for path in paths:
        intended = HTML_CASES[path.stem][0]
        outcome = found[str(path)]
        violations = [item['id'] for item in outcome['violations']]
        incomplete = [item['id'] for item in outcome['incomplete']]
        if path.stem == 'pass':
            status = 'unexpected violations' if violations else 'no violations'
        elif intended is None:
            status = 'other violations' if violations else 'not detected (expected)'
        elif intended in violations:
            status = 'detected'
        else:
            status = 'needs review (incomplete)' if intended in incomplete else 'not detected'
        report[path.name] = {'intended rule': intended, 'status': status, 'violations': outcome['violations'],
                             'incomplete': incomplete, 'axe': outcome['axe']}
    return report


def check_epub(path):
    epubcheck = subprocess.run(['java', '-jar', '/opt/epubcheck/epubcheck.jar', str(path), '--json', '-'], capture_output=True, text=True)
    messages = json.loads(epubcheck.stdout).get('messages', []) if epubcheck.stdout.strip().startswith('{') else []
    report_dir = Path(tempfile.mkdtemp())
    ace = subprocess.run(['ace-cli', '--silent', '--force', '--outdir', str(report_dir), str(path)], capture_output=True, text=True)
    ace_result = {'exit code': ace.returncode}
    report_file = report_dir / 'report.json'
    if report_file.exists():
        report = json.loads(report_file.read_text())
        rules = {}

        def walk(node):
            if isinstance(node, dict):
                test = node.get('earl:test')
                if isinstance(test, dict) and 'dct:title' in test:
                    rules[test['dct:title']] = test.get('earl:impact')
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)
        walk(report.get('assertions', []))
        ace_result.update({'outcome': report.get('earl:result', {}).get('earl:outcome'), 'violations': dict(sorted(rules.items())),
                           'a11y metadata missing': report.get('a11y-metadata', {}).get('missing', [])})
    else:
        ace_result['error'] = (ace.stderr.strip() or ace.stdout.strip()).splitlines()[-3:]
    shutil.rmtree(report_dir)
    return {'epubcheck': {'exit code': epubcheck.returncode,
                          'messages': sorted({f'{m["severity"]} {m["ID"]}: {m["message"][:120]}' for m in messages})},
            'ace': ace_result}


def check_images(paths):
    result = subprocess.run(['exiftool', '-j', '-G1', '-XMP-iptcCore:AltTextAccessibility', '-XMP-iptcCore:ExtDescrAccessibility',
                             '-XMP-dc:Description', *map(str, paths)], capture_output=True, text=True)
    return {Path(item.pop('SourceFile')).name: item for item in json.loads(result.stdout)}


def tool_versions():
    def first_line(command):
        result = subprocess.run(command, capture_output=True, text=True)
        return ((result.stdout or result.stderr).strip().splitlines() or [''])[0]
    return {'veraPDF': sorted(p.name for p in Path('/opt/verapdf').glob('validation-model-*.jar')),
            'axe-core': json.loads(Path('/opt/node/node_modules/axe-core/package.json').read_text())['version'],
            'chromium': first_line(['chromium', '--version']), 'ace': first_line(['ace-cli', '--version']),
            'epubcheck': first_line(['java', '-jar', '/opt/epubcheck/epubcheck.jar', '--version']),
            'exiftool': first_line(['exiftool', '-ver']), 'libreoffice': first_line(['soffice', '--version'])}


def build(out):
    for name in DIRS:
        (out / name).mkdir(parents=True, exist_ok=True)
    for step in (build_pdf, build_html, build_office, build_epubs, build_images, build_text_files):
        step(out)


if __name__ == '__main__':
    work = Path(tempfile.mkdtemp())
    build(work / 'a')
    build(work / 'b')
    built = sorted(p.relative_to(work / 'a') for p in (work / 'a').rglob('*') if p.is_file())
    not_reproducible = [str(p) for p in built if (work / 'a' / p).read_bytes() != (work / 'b' / p).read_bytes()]
    for relative in built:
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(work / 'a' / relative, root / relative)
    shutil.rmtree(work)
    versions = tool_versions()
    print('not reproducible:', not_reproducible, flush=True)
    pdfs = sorted((root / 'pdf').glob('*.pdf'))
    office_pdfs = sorted((root / 'office').glob('*.pdf'))
    reference = root.parent / 'text' / 'pdf' / 'pdf_ua_1_tagged.pdf'
    pdf_results = check_pdfs(pdfs + office_pdfs + [reference])
    reports = {
        'pdf': {path.name: pdf_results[path.name] for path in pdfs} | {'../../text/pdf/pdf_ua_1_tagged.pdf': pdf_results[reference.name]},
        'office': {path.name: pdf_results[path.name] for path in office_pdfs},
        'html': check_html(sorted((root / 'html').glob('*.html'))),
        'epub': {path.name: check_epub(path) for path in sorted((root / 'epub').glob('*.epub'))},
        'image': check_images(sorted(p for p in (root / 'image').iterdir() if p.suffix in ('.png', '.jpg'))),
    }
    for name, report in reports.items():
        relevant = [item for item in not_reproducible if item.startswith(name + '/')]
        (root / name / 'expected.json').write_text(json.dumps({'versions': versions, 'not reproducible': relevant, 'results': report},
                                                              indent=1, ensure_ascii=False) + '\n')
    html = reports['html']
    print('html:', {status: sum(1 for r in html.values() if r['status'] == status) for status in sorted({r['status'] for r in html.values()})})
    for name, result in reports['html'].items():
        if result['status'] in ('not detected', 'needs review (incomplete)', 'other violations', 'unexpected violations'):
            print(f'  {name}: {result["status"]}, violations {[v["id"] for v in result["violations"]]}')
    for name, result in reports['pdf'].items():
        print('pdf', name, {flavour: (r.get('compliant'), len(r.get('failed rules', [])), r.get('error')) for flavour, r in result.items()})
    for name, result in reports['office'].items():
        print('office', name, {flavour: (r.get('compliant'), len(r.get('failed rules', []))) for flavour, r in result.items()})
    print(json.dumps(reports['epub'], indent=1)[:3000])
    print(json.dumps(reports['image'], indent=1, ensure_ascii=False)[:1500])
