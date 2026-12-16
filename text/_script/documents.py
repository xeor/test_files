#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["python-docx", "odfpy", "ebooklib", "fpdf2", "cryptography"]
# ///
import html
from datetime import datetime, timezone
from pathlib import Path

from docx import Document
from ebooklib import epub
from fpdf import FPDF
from fpdf.enums import EncryptionMethod
from odf.opendocument import OpenDocumentText
from odf.text import H, P

text = Path(__file__).resolve().parent.parent
src = text.parent / 'archive_compressed' / '_sourcefiles'
doc_dir = text / 'doc'
read_dir = text / 'read'
doc_dir.mkdir(exist_ok=True)
read_dir.mkdir(exist_ok=True)

title = 'Lorem ipsum'
paragraphs = [' '.join((src / name).read_text().split()) for name in ('lorem1.txt', 'lorem2.txt')]

docx = Document()
docx.add_heading(title, level=1)
for paragraph in paragraphs:
    docx.add_paragraph(paragraph)
docx.core_properties.title = title
docx.save(doc_dir / 'lorem.docx')

odt = OpenDocumentText()
odt.text.addElement(H(outlinelevel=1, text=title))
for paragraph in paragraphs:
    odt.text.addElement(P(text=paragraph))
odt.save(str(doc_dir / 'lorem.odt'))

rtf = '{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Helvetica;}}\n{\\b\\fs32 ' + title + '}\\par\n'
rtf += ''.join(f'{paragraph}\\par\n' for paragraph in paragraphs) + '}\n'
(doc_dir / 'lorem.rtf').write_text(rtf)

body = f'<h1>{title}</h1>\n' + ''.join(f'<p>{html.escape(paragraph)}</p>\n' for paragraph in paragraphs)
(doc_dir / 'lorem.html').write_text(
    f'<!DOCTYPE html>\n<html lang="la">\n<head>\n<meta charset="utf-8">\n<title>{title}</title>\n</head>\n<body>\n{body}</body>\n</html>\n'
)
(doc_dir / 'lorem.md').write_text(f'# {title}\n\n' + '\n\n'.join(paragraphs) + '\n')


def pdf(path, password=None):
    document = FPDF()
    document.set_title(title)
    document.set_creation_date(datetime(2013, 6, 24, tzinfo=timezone.utc))
    document.add_page()
    document.set_font('helvetica', 'B', 18)
    document.cell(text=title, new_x='LMARGIN', new_y='NEXT')
    document.set_font('helvetica', size=11)
    for paragraph in paragraphs:
        document.multi_cell(0, 6, paragraph, new_x='LMARGIN', new_y='NEXT')
        document.ln(4)
    if password:
        document.set_encryption(owner_password=password, user_password=password, encryption_method=EncryptionMethod.AES_256)
    document.output(str(path))


pdf(read_dir / 'lorem.pdf')
pdf(read_dir / 'lorem_aes256_p4ssw0rd.pdf', 'p4ssw0rd')

book = epub.EpubBook()
book.set_identifier('test-files-lorem')
book.set_title(title)
book.set_language('la')
chapter = epub.EpubHtml(title=title, file_name='lorem.xhtml', lang='la')
chapter.content = body
book.add_item(chapter)
book.toc = [chapter]
book.spine = ['nav', chapter]
book.add_item(epub.EpubNcx())
book.add_item(epub.EpubNav())
epub.write_epub(str(read_dir / 'lorem.epub'), book)
