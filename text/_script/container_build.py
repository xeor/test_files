#!/usr/bin/env python3
# Run: _script/container.sh text
# text/doc/: LaTeX + BibTeX (and its PDF), reStructuredText, AsciiDoc, Org, man page, DjVu with text layer, PPT, PPS, DOT,
# DOTX, ODG, Flat ODF (.fodt, .fodp), OOXML Strict DOCX (by hand), CHM; each read back by another tool.
# text/edge_case/: LaTeX \write18 and \input{/etc/passwd}; pdflatex results per setting in expected.json.
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

text = Path(__file__).resolve().parent.parent
root = text.parent
doc = text / 'doc'
edge = text / 'edge_case'
tmp = Path(tempfile.mkdtemp())
TEX_ENV = {**os.environ, 'SOURCE_DATE_EPOCH': '1372032000', 'FORCE_SOURCE_DATE': '1', 'max_print_line': '10000'}
paragraphs = [' '.join(p.split()) for p in (doc / 'lorem.md').read_text().split('\n\n')[1:] if p.strip()]
LO = ['soffice', '--headless', '--norestore', f'-env:UserInstallation=file://{tmp}/lo']


def run(*cmd, cwd=None, env=None, check=True):
    return subprocess.run(cmd, cwd=cwd, env=env, check=check, capture_output=True, text=True, errors='replace')


def check_lorem(name, extracted):
    assert 'Lorem ipsum' in ' '.join(extracted.split()), f'{name}: no "Lorem ipsum" in {extracted[:200]!r}'
    print(f'{name}: {run("file", "-b", str(doc / name)).stdout.strip()[:100]}')


def pdf_text(pdf):
    return run('pdftotext', '-layout', str(pdf), '-').stdout


def pandoc_formats():
    man_meta = ['-M', 'title=LOREM', '-M', 'section=1', '-M', 'date=2013-06-24']
    for name, fmt, extra in (('lorem.rst', 'rst', []), ('lorem.adoc', 'asciidoc', []), ('lorem.org', 'org', []), ('lorem.1', 'man', man_meta)):
        run('pandoc', 'lorem.md', '-s', '-t', fmt, *extra, '-o', name, cwd=doc)
    for name, fmt in (('lorem.rst', 'rst'), ('lorem.org', 'org'), ('lorem.1', 'man')):
        check_lorem(name, run('pandoc', '-f', fmt, '-t', 'plain', name, cwd=doc).stdout)
    check_lorem('lorem.adoc', run('asciidoctor', '-o', '-', 'lorem.adoc', cwd=doc).stdout)


def latex():
    shutil.copy(root / 'data/reference/references.bib', doc / 'lorem.bib')
    (doc / 'lorem.tex').write_text('\n'.join([
        r'\pdftrailerid{}',
        r'\documentclass{article}',
        r'\usepackage{url}',
        r'\title{Lorem ipsum}',
        r'\author{Test Files}',
        r'\date{2013-06-24}',
        r'\begin{document}',
        r'\maketitle',
        '',
        paragraphs[0] + r' \cite{nordmann2013files}',
        '',
        paragraphs[1] + r' \cite{public2010lorem,aase2012unicode}',
        '',
        r'\bibliographystyle{plain}',
        r'\bibliography{lorem}',
        r'\end{document}',
        '']))
    build = tmp / 'latex'
    build.mkdir()
    for name in ('lorem.tex', 'lorem.bib'):
        shutil.copy(doc / name, build / name)
    pdflatex = ('pdflatex', '-interaction=nonstopmode', '-halt-on-error', 'lorem.tex')
    run(*pdflatex, cwd=build, env=TEX_ENV)
    run('bibtex', 'lorem', cwd=build, env=TEX_ENV)
    run(*pdflatex, cwd=build, env=TEX_ENV)
    run(*pdflatex, cwd=build, env=TEX_ENV)
    shutil.copy(build / 'lorem.pdf', doc / 'lorem_latex.pdf')
    extracted = pdf_text(doc / 'lorem_latex.pdf')
    assert 'Nordmann' in extracted and '[1]' in extracted, extracted
    check_lorem('lorem_latex.pdf', extracted)


WRITE18 = r'''\documentclass{article}
\begin{document}
\immediate\write18{echo test_files: code ran from LaTeX write18}
Shell escape test.
\end{document}
'''
INPUT_PASSWD = r'''\documentclass{article}
\begin{document}
\catcode`\_=12 \catcode`\#=12 \catcode`\&=12 \catcode`\$=12 \catcode`\^=12 \catcode`\%=12 \catcode`\~=12
\input{/etc/passwd}
\end{document}
'''


def latex_hostile():
    tex = run('pdflatex', '--version').stdout.splitlines()[0]
    expected = {}

    name = 'latex_write18_shell_escape_echo.tex'
    (edge / name).write_text(WRITE18)
    results = {}
    for label, flags in (('default (shell_escape=p, restricted)', []), ('-no-shell-escape', ['-no-shell-escape']), ('-shell-escape', ['-shell-escape'])):
        build = tmp / f'write18{len(results)}'
        build.mkdir()
        shutil.copy(edge / name, build / name)
        run('pdflatex', '-interaction=nonstopmode', *flags, name, cwd=build, env=TEX_ENV, check=False)
        log = (build / name).with_suffix('.log').read_text(errors='replace')
        found = re.search(r'runsystem\((.*?)\)\.\.\.([^\n]*)', log)
        results[f'pdflatex {label}'] = found.group(2).rstrip('.') if found else 'no runsystem line'
    expected[f'text/edge_case/{name}'] = {'tex': tex, **results}

    name = 'latex_input_etc_passwd.tex'
    (edge / name).write_text(INPUT_PASSWD)
    results = {}
    for label, env in (('default (openin_any=a)', {}), ('openin_any=p', {'openin_any': 'p'})):
        build = tmp / f'input{len(results)}'
        build.mkdir()
        shutil.copy(edge / name, build / name)
        run('pdflatex', '-interaction=nonstopmode', name, cwd=build, env={**TEX_ENV, **env}, check=False)
        pdf = (build / name).with_suffix('.pdf')
        log = (build / name).with_suffix('.log').read_text(errors='replace')
        error = next((line for line in log.splitlines() if line.startswith('! ')), None)
        results[f'pdflatex {label}'] = {'/etc/passwd in PDF': pdf.exists() and 'root:x:0:0' in pdf_text(pdf), 'first error': error}
    expected[f'text/edge_case/{name}'] = {'tex': tex, **results}

    (edge / 'expected.json').write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')
    print(json.dumps(expected, indent=1))


def djvu():
    run('pdf2djvu', '-o', str(doc / 'lorem.djvu'), str(text / 'read/lorem.pdf'))
    check_lorem('lorem.djvu', run('djvutxt', str(doc / 'lorem.djvu')).stdout)


def lo_convert(src, ext, filter_name, out_name, infilter=None):
    outdir = tmp / 'lo_out'
    run(*LO, *([f'--infilter={infilter}'] if infilter else []), '--convert-to', f'{ext}:{filter_name}', '--outdir', str(outdir), str(src))
    shutil.move(outdir / f'{src.stem}.{ext}', doc / out_name)


def lo_check(name):
    outdir = tmp / 'lo_check'
    run(*LO, '--convert-to', 'pdf', '--outdir', str(outdir), str(doc / name))
    check_lorem(name, pdf_text(outdir / f'{Path(name).stem}.pdf'))


def libreoffice():
    for src, ext, filter_name, out_name, infilter in (
            (doc / 'lorem.pptx', 'ppt', 'MS PowerPoint 97', 'lorem.ppt', None),
            (doc / 'lorem.pptx', 'pps', 'MS PowerPoint 97 AutoPlay', 'lorem.pps', None),
            (doc / 'lorem.docx', 'dot', 'MS Word 97 Vorlage', 'lorem.dot', None),
            (doc / 'lorem.docx', 'dotx', 'MS Word 2007 XML Template', 'lorem.dotx', None),
            (doc / 'lorem.odt', 'fodt', 'OpenDocument Text Flat XML', 'lorem.fodt', None),
            (doc / 'lorem.pptx', 'fodp', 'OpenDocument Presentation Flat XML', 'lorem.fodp', None),
            (text / 'read/lorem.pdf', 'odg', 'draw8', 'lorem.odg', 'draw_pdf_import')):
        lo_convert(src, ext, filter_name, out_name, infilter)
        lo_check(out_name)


def ooxml_strict():
    w = 'http://purl.oclc.org/ooxml/wordprocessingml/main'
    body = ''.join(f'<w:p><w:r><w:t>{html.escape(p)}</w:t></w:r></w:p>' for p in ['Lorem ipsum', *paragraphs])
    parts = {
        '[Content_Types].xml': '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                               '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                               '<Default Extension="xml" ContentType="application/xml"/>'
                               '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                               '</Types>',
        '_rels/.rels': '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                       '<Relationship Id="rId1" Type="http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument" Target="word/document.xml"/>'
                       '</Relationships>',
        'word/document.xml': f'<w:document xmlns:w="{w}" w:conformance="strict"><w:body>{body}<w:sectPr/></w:body></w:document>',
    }
    with zipfile.ZipFile(doc / 'lorem_ooxml_strict.docx', 'w', zipfile.ZIP_DEFLATED) as z:
        for name, xml in parts.items():
            z.writestr(zipfile.ZipInfo(name, (2013, 6, 24, 0, 0, 0)), '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + xml)
    lo_check('lorem_ooxml_strict.docx')


def chm():
    src = tmp / 'chm'
    src.mkdir()
    body = ''.join(f'<p>{html.escape(p)}</p>' for p in paragraphs)
    (src / 'index.html').write_text(f'<!DOCTYPE html>\n<html><head><title>Lorem ipsum</title></head><body><h1>Lorem ipsum</h1>{body}</body></html>\n')
    (src / 'toc.hhc').write_text('<html><body><ul><li><object type="text/sitemap"><param name="Name" value="Lorem ipsum">'
                                 '<param name="Local" value="index.html"></object></ul></body></html>\n')
    (src / 'lorem.hhp').write_text('[OPTIONS]\nCompiled file=lorem.chm\nContents file=toc.hhc\nDefault topic=index.html\n'
                                   'Title=Lorem ipsum\nLanguage=0x409 English (United States)\n\n[FILES]\nindex.html\n')
    run('chmcmd', 'lorem.hhp', cwd=src)
    shutil.move(src / 'lorem.chm', doc / 'lorem.chm')
    run('chmls', 'extract', str(doc / 'lorem.chm'), '/index.html', str(tmp / 'chm_index.html'))
    check_lorem('lorem.chm', (tmp / 'chm_index.html').read_text())


if __name__ == '__main__':
    pandoc_formats()
    latex()
    latex_hostile()
    djvu()
    libreoffice()
    ooxml_strict()
    chm()
    shutil.rmtree(tmp)
