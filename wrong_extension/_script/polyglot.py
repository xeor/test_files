#!/usr/bin/env python3
# Files that are valid as two formats at once
import shutil
import zipfile
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'polyglot'
out.mkdir(exist_ok=True)
repo = out.parent.parent
DATE = (2013, 6, 24, 0, 0, 0)
lorem = (repo / 'archive_compressed' / '_sourcefiles' / 'lorem1.txt').read_bytes()

# GIF + JavaScript: the logical screen width bytes are "/*", the GIF trailer is followed by "*/=alert(...)"
gif = (
    b'GIF89a' + b'/*' + b'\x01\x00' + b'\x80\x00\x00' + b'\x00\x00\xff\xff\xff\xff'
    + b',\x00\x00\x00\x00\x01\x00\x01\x00\x00' + b'\x02\x02\x44\x01\x00' + b';'
)
assert b'*/' not in gif[8:]
(out / 'gif_javascript.gif').write_bytes(gif + b'*/=alert("test_files GIF/JS polyglot");\n')


def append_zip(source, target):
    shutil.copyfile(source, target)
    with zipfile.ZipFile(target, 'a') as archive:
        archive.writestr(zipfile.ZipInfo('lorem1.txt', DATE), lorem, zipfile.ZIP_DEFLATED)


append_zip(repo / 'text' / 'read' / 'lorem.pdf', out / 'pdf_zip.pdf')
append_zip(repo / 'image' / 'object' / 'human_male_face_300x329.jpg', out / 'jpg_zip.jpg')
append_zip(repo / 'image' / 'color' / 'yellow_8x8.png', out / 'png_zip.png')

# HTML in front, PDF parsers search the first 1024 bytes for the header
pdf = (repo / 'text' / 'read' / 'lorem.pdf').read_bytes()
html = b'<!DOCTYPE html><html><body><p>test_files HTML/PDF polyglot</p><!--\n'
(out / 'html_pdf.pdf').write_bytes(html + pdf + b'\n-->\n</body></html>\n')
