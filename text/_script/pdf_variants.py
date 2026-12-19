#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pikepdf", "pyhanko", "pyhanko-certvalidator", "cryptography", "fonttools", "matplotlib", "pillow"]
# ///
# PDF variants: PDF/A-2b, tagged PDF/UA-1, PDF 2.0, XFA, linearized, owner-password permissions, PAdES signature; signed files
# changed afterwards (new content, shadow hide-and-replace) with pyHanko's verdict in edge_case/expected.json.
import hashlib
import io
import json
import textwrap
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path

import pikepdf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from font import dejavu_subset
from fontTools.ttLib import TTFont
from PIL import ImageCms
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.keys import load_cert_from_pemder, load_private_key_from_pemder_data
from pyhanko.sign import fields, signers
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.registry import SimpleCertificateStore

text = Path(__file__).resolve().parent.parent
pdf_dir, edge_dir = text / 'pdf', text / 'edge_case'
pdf_dir.mkdir(exist_ok=True)
src = text.parent / 'archive_compressed' / '_sourcefiles'
chain = text.parent / 'crypto' / 'certificate' / 'chain'
title = 'Lorem ipsum'
paragraphs = [' '.join((src / name).read_text().split()) for name in ('lorem1.txt', 'lorem2.txt')]
DATE_PDF, DATE_XMP = "D:20130624000000Z", '2013-06-24T00:00:00Z'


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

    def output(self, root, version='1.7', info=None):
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
        out += (f'trailer\n<< /Size {len(self.objects) + 1} /Root {root} 0 R {info_ref}/ID [<{doc_id}> <{doc_id}>] >>\n'
                f'startxref\n{xref}\n%%EOF\n').encode()
        return out


def pdf_string(s):
    return '(' + s.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)') + ')'


def embedded_font(b):
    """Subset DejaVu Sans as a simple TrueType font with WinAnsiEncoding (ASCII only)."""
    data = dejavu_subset(''.join(chr(c) for c in range(32, 127)))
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


def xmp(extra_ns='', extra=''):
    return (f'<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>\n<x:xmpmeta xmlns:x="adobe:ns:meta/">'
            '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
            f'xmlns:pdf="http://ns.adobe.com/pdf/1.3/" {extra_ns}>'
            f'<dc:title><rdf:Alt><rdf:li xml:lang="x-default">{title}</rdf:li></rdf:Alt></dc:title>'
            f'<dc:language><rdf:Bag><rdf:li>la</rdf:li></rdf:Bag></dc:language>'
            f'<xmp:CreateDate>{DATE_XMP}</xmp:CreateDate><xmp:ModifyDate>{DATE_XMP}</xmp:ModifyDate>'
            f'<pdf:Producer>test_files</pdf:Producer>{extra}</rdf:Description></rdf:RDF></x:xmpmeta>\n'
            '<?xpacket end="w"?>').encode()


def text_blocks():
    """(tag, lines) for the heading and paragraphs."""
    return [('H1', [title])] + [('P', textwrap.wrap(p, 85)) for p in paragraphs]


def content_stream(tagged):
    ops, y, mcid = [], 740, 0
    for tag, lines in text_blocks():
        size = 18 if tag == 'H1' else 10
        if tagged:
            ops.append(f'/{tag} << /MCID {mcid} >> BDC')
            mcid += 1
        ops.append(f'BT /F1 {size} Tf {size + 3} TL 60 {y} Td')
        ops += [f'{pdf_string(line)} \'' for line in lines]
        ops.append('ET')
        if tagged:
            ops.append('EMC')
        y -= (size + 3) * len(lines) + 16
    return '\n'.join(ops)


def archival(path, tagged):
    b = Builder()
    root, pages, page = b.reserve(), b.reserve(), b.reserve()
    font = embedded_font(b)
    content = b.stream(content_stream(tagged))
    if tagged:
        ns = 'xmlns:pdfuaid="http://www.aiim.org/pdfua/ns/id/"'
        metadata = b.stream(xmp(ns, '<pdfuaid:part>1</pdfuaid:part>'), '/Type /Metadata /Subtype /XML ')
    else:
        ns = 'xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"'
        metadata = b.stream(xmp(ns, '<pdfaid:part>2</pdfaid:part><pdfaid:conformance>B</pdfaid:conformance>'), '/Type /Metadata /Subtype /XML ')
    icc = ImageCms.ImageCmsProfile(ImageCms.createProfile('sRGB')).tobytes()
    icc_ref = b.stream(icc, '/N 3 ')
    intent = b.add(f'<< /Type /OutputIntent /S /GTS_PDFA1 /OutputConditionIdentifier (sRGB IEC61966-2.1) /Info (sRGB) '
                   f'/DestOutputProfile {icc_ref} 0 R >>')
    info = b.add(f'<< /Title {pdf_string(title)} /Producer (test_files) /CreationDate ({DATE_PDF}) /ModDate ({DATE_PDF}) >>')
    page_extra, catalog_extra = '', ''
    if tagged:
        struct_root, document = b.reserve(), b.reserve()
        kids = [b.add(f'<< /Type /StructElem /S /{tag} /P {document} 0 R /Pg {page} 0 R /K {mcid} >>')
                for mcid, (tag, _) in enumerate(text_blocks())]
        refs = ' '.join(f'{k} 0 R' for k in kids)
        b.set(document, f'<< /Type /StructElem /S /Document /P {struct_root} 0 R /K [{refs}] >>')
        b.set(struct_root, f'<< /Type /StructTreeRoot /K [{document} 0 R] /ParentTree << /Nums [0 [{refs}]] >> /ParentTreeNextKey 1 >>')
        page_extra = '/StructParents 0 /Tabs /S '
        catalog_extra = (f'/MarkInfo << /Marked true >> /StructTreeRoot {struct_root} 0 R '
                         '/ViewerPreferences << /DisplayDocTitle true >> ')
    b.set(page, f'<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> '
                f'/Contents {content} 0 R {page_extra}>>')
    b.set(pages, f'<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>')
    b.set(root, f'<< /Type /Catalog /Pages {pages} 0 R /Metadata {metadata} 0 R /OutputIntents [{intent} 0 R] /Lang (la) {catalog_extra}>>')
    path.write_bytes(b.output(root, info=info))


archival(pdf_dir / 'pdf_a_2b.pdf', tagged=False)
archival(pdf_dir / 'pdf_ua_1_tagged.pdf', tagged=True)

# PDF 2.0: no Info dictionary, metadata in XMP only
b = Builder()
root, pages, page = b.reserve(), b.reserve(), b.reserve()
font = embedded_font(b)
content = b.stream(content_stream(False))
metadata = b.stream(xmp(), '/Type /Metadata /Subtype /XML ')
b.set(page, f'<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {content} 0 R >>')
b.set(pages, f'<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>')
b.set(root, f'<< /Type /Catalog /Pages {pages} 0 R /Metadata {metadata} 0 R /Lang (la) >>')
(pdf_dir / 'pdf_2.0.pdf').write_bytes(b.output(root, version='2.0'))

# XFA form (needs an XFA-capable reader such as Adobe Reader; others show the fallback page)
xfa = '''<?xml version="1.0" encoding="UTF-8"?>
<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/">
<template xmlns="http://www.xfa.org/schema/xfa-template/3.3/">
<subform name="form1" layout="tb" locale="en_US">
<pageSet><pageArea name="Page1"><contentArea x="0.5in" y="0.5in" w="7.5in" h="10in"/><medium stock="letter" short="8.5in" long="11in"/></pageArea></pageSet>
<subform w="7.5in" layout="tb">
<draw w="7.5in" h="0.5in"><value><text>Test Files XFA form</text></value><font typeface="Helvetica" size="18pt"/></draw>
<field name="Name" w="4in" h="0.4in"><ui><textEdit/></ui><caption reserve="1in"><value><text>Name</text></value></caption></field>
<field name="Amount" w="4in" h="0.4in"><ui><numericEdit/></ui><caption reserve="1in"><value><text>Amount</text></value></caption></field>
</subform>
</subform>
</template>
<xfa:datasets xmlns:xfa="http://www.xfa.org/schema/xfa-data/1.0/"><xfa:data><form1><Name>Test Files</Name><Amount>100</Amount></form1></xfa:data></xfa:datasets>
</xdp:xdp>
'''
b = Builder()
root, pages, page = b.reserve(), b.reserve(), b.reserve()
font = b.add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>')
content = b.stream('BT /F1 14 Tf 60 720 Td (This is a dynamic XFA form. Open it in a reader with XFA support.) Tj ET')
xfa_ref = b.stream(xfa)
b.set(page, f'<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {content} 0 R >>')
b.set(pages, f'<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>')
b.set(root, f'<< /Type /Catalog /Pages {pages} 0 R /AcroForm << /Fields [] /XFA {xfa_ref} 0 R >> /NeedsRendering true >>')
(pdf_dir / 'xfa_dynamic_form.pdf').write_bytes(b.output(root))

# Linearized ("fast web view") and owner-password-only permissions (opens without a password)
lorem_pdf = text / 'read' / 'lorem.pdf'
with pikepdf.open(lorem_pdf) as document:
    document.save(pdf_dir / 'linearized_fast_web_view.pdf', linearize=True, deterministic_id=True)
with pikepdf.open(lorem_pdf) as document:
    deny = pikepdf.Permissions(accessibility=True, extract=False, modify_annotation=False, modify_assembly=False,
                               modify_form=False, modify_other=False, print_lowres=False, print_highres=False)
    document.save(pdf_dir / 'permissions_no_print_no_copy_owner_p4ssw0rd.pdf',
                  encryption=pikepdf.Encryption(owner='p4ssw0rd', user='', R=6, allow=deny))

# PAdES signature: document-signing certificate issued by crypto/certificate/chain intermediate CA, and the same file changed after signing
intermediate_key = serialization.load_pem_private_key((chain / 'intermediate_ca_key.pem').read_bytes(), None)
intermediate = x509.load_pem_x509_certificate((chain / 'intermediate_ca_cert.pem').read_bytes())
signing_key = ec.generate_private_key(ec.SECP256R1())
subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test Files Document Signer'),
                     x509.NameAttribute(NameOID.EMAIL_ADDRESS, 'signer@test-files.example')])
now = datetime.now(timezone.utc).replace(microsecond=0)
signing_cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(intermediate.subject)
                .public_key(signing_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier('1.3.6.1.5.5.7.3.36'), ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.RFC822Name('signer@test-files.example')]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(signing_key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(intermediate.public_key()), critical=False)
                .sign(intermediate_key, hashes.SHA256()))
(pdf_dir / 'signed_pades_signer_cert.pem').write_bytes(signing_cert.public_bytes(serialization.Encoding.PEM))
signer = signers.SimpleSigner(
    signing_cert=load_cert_from_pemder(str(pdf_dir / 'signed_pades_signer_cert.pem')),
    signing_key=load_private_key_from_pemder_data(signing_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                            serialization.NoEncryption()), None),
    cert_registry=SimpleCertificateStore.from_certs([load_cert_from_pemder(str(chain / 'intermediate_ca_cert.pem'))]))
signed = io.BytesIO()
with open(lorem_pdf, 'rb') as source:
    signers.sign_pdf(IncrementalPdfFileWriter(source),
                     signers.PdfSignatureMetadata(field_name='Signature1', subfilter=fields.SigSeedSubFilter.PADES,
                                                  reason='test_files', location='Oslo'),
                     signer=signer, output=signed)
(pdf_dir / 'signed_pades.pdf').write_bytes(signed.getvalue())

writer = IncrementalPdfFileWriter(io.BytesIO(signed.getvalue()))
page_ref = writer.root['/Pages']['/Kids'][0]
page_obj = page_ref.get_object()
font_ref = writer.add_object(generic.DictionaryObject({generic.NameObject('/Type'): generic.NameObject('/Font'),
                                                       generic.NameObject('/Subtype'): generic.NameObject('/Type1'),
                                                       generic.NameObject('/BaseFont'): generic.NameObject('/Helvetica')}))
page_obj['/Contents'] = writer.add_object(generic.StreamObject(stream_data=b'BT /TF 24 Tf 60 700 Td (Amount: 9999 EUR, changed after signing) Tj ET'))
page_obj['/Resources'] = generic.DictionaryObject({generic.NameObject('/Font'): generic.DictionaryObject({generic.NameObject('/TF'): font_ref})})
writer.update_container(page_obj)
modified = io.BytesIO()
writer.write(modified)
(edge_dir / 'pdf_signed_then_content_changed.pdf').write_bytes(modified.getvalue())

# Shadow attack, hide-and-replace (Mainka et al. 2021): the replacement content is signed but unused; the update only re-points /Contents
with pikepdf.open(lorem_pdf) as document:
    shadow = document.make_stream(b'BT /F1 24.00 Tf 60 700 Td (Amount: 9999 EUR, signed while hidden) Tj ET')
    document.Root.TFShadowContent = shadow
    prepared = io.BytesIO()
    document.save(prepared, deterministic_id=True)
shadow_signed = io.BytesIO()
signers.sign_pdf(IncrementalPdfFileWriter(io.BytesIO(prepared.getvalue())),
                 signers.PdfSignatureMetadata(field_name='Signature1', subfilter=fields.SigSeedSubFilter.PADES, reason='test_files', location='Oslo'),
                 signer=signer, output=shadow_signed)
writer = IncrementalPdfFileWriter(io.BytesIO(shadow_signed.getvalue()))
page_obj = writer.root['/Pages']['/Kids'][0].get_object()
page_obj['/Contents'] = writer.root.raw_get('/TFShadowContent')
writer.update_container(page_obj)
shadowed = io.BytesIO()
writer.write(shadowed)
(edge_dir / 'pdf_shadow_attack_hide_and_replace.pdf').write_bytes(shadowed.getvalue())

trust = ValidationContext(trust_roots=[load_cert_from_pemder(str(chain / 'root_ca_cert.pem'))],
                          other_certs=[load_cert_from_pemder(str(chain / 'intermediate_ca_cert.pem'))], allow_fetching=False)
expected_path = edge_dir / 'expected.json'
expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}
for name in ('pdf_signed_then_content_changed.pdf', 'pdf_shadow_attack_hide_and_replace.pdf'):
    status = validate_pdf_signature(PdfFileReader(io.BytesIO((edge_dir / name).read_bytes())).embedded_signatures[0], trust)
    expected[f'text/edge_case/{name}'] = {f'pyHanko {version("pyhanko")} validate_pdf_signature': {
        'intact': status.intact, 'valid': status.valid, 'coverage': status.coverage.name,
        'modification_level': status.modification_level.name if status.modification_level else None,
        'docmdp_ok': status.docmdp_ok, 'bottom_line': status.bottom_line}}
    print(name, expected[f'text/edge_case/{name}'])
expected_path.write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')
