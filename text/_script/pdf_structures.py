#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pikepdf", "pypdf", "pyhanko", "cryptography", "pillow"]
# ///
# text/pdf/: optional content layers, portfolio, one page with CCITT G4 / JBIG2 (MMR generic region, by hand) / JPX / DCT /
# Flate images, object + xref streams, FDF and XFDF for edge_case/pdf_acroform_fields.pdf, public-key encryption (RSA key transport and ECDH, recipient keys next to them).
# text/edge_case/: actions (GoToR, SubmitForm, ImportData, file URI; all example.invalid), page tree cycle, Flate bomb,
# /Length past EOF; pikepdf and pypdf results merged into edge_case/expected.json (container adds qpdf/poppler).
import io
import json
import struct
import subprocess
import sys
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pikepdf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from pikepdf import Array, Dictionary, Name, String
from PIL import Image, ImageDraw, TiffImagePlugin
from pyhanko.keys import load_cert_from_pemder
from pyhanko.pdf_utils.crypt import SimpleEnvelopeKeyDecrypter
from pyhanko.pdf_utils.crypt.pubkey import RecipientEncryptionPolicy
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import copy_into_new_writer

text = Path(__file__).resolve().parent.parent
repo = text.parent
pdf_dir, edge = text / 'pdf', text / 'edge_case'
chain = repo / 'crypto' / 'certificate' / 'chain'
lorem_pdf = text / 'read' / 'lorem.pdf'
lorem = (repo / 'archive_compressed' / '_sourcefiles' / 'lorem1.txt').read_text()
TARGET = 'example.invalid'
IMAGE_SIZE = (200, 100)
TIMEOUT = 20


def new_pdf(version='1.7'):
    pdf = pikepdf.new()
    pdf.Root.Version = Name('/' + version)
    return pdf


def font(pdf):
    return pdf.make_indirect(Dictionary(Type=Name.Font, Subtype=Name.Type1, BaseFont=Name.Helvetica, Encoding=Name.WinAnsiEncoding))


def text_ops(lines, x=72, y=720, size=12):
    escaped = (line.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)') for line in lines)
    body = ' T* '.join(f'({line}) Tj' for line in escaped)
    return f'BT /F1 {size} Tf {size * 1.4:.1f} TL {x} {y} Td {body} ET\n'


def add_page(pdf, content, resources=None):
    resources = Dictionary(Font=Dictionary(F1=font(pdf)), **(resources or {}))
    page = pikepdf.Page(Dictionary(Type=Name.Page, MediaBox=[0, 0, 612, 792], Resources=resources,
                                   Contents=pdf.make_stream(content.encode('latin-1'))))
    pdf.pages.append(page)
    return pdf.pages[-1]


def save(pdf, path, **kwargs):
    pdf.save(path, deterministic_id=True, **kwargs)
    print(path.relative_to(repo))


def layers():
    pdf = new_pdf('1.5')
    visible = pdf.make_indirect(Dictionary(Type=Name.OCG, Name=String('Visible layer')))
    hidden = pdf.make_indirect(Dictionary(Type=Name.OCG, Name=String('Hidden layer')))
    pdf.Root.OCProperties = Dictionary(OCGs=[visible, hidden], D=Dictionary(Name=String('Default'), Order=[visible, hidden], ON=[visible], OFF=[hidden]))
    content = ('/OC /L1 BDC ' + text_ops(['Visible layer: shown by viewers.']) + 'EMC\n'
               '/OC /L2 BDC ' + text_ops(['Hidden layer: off by default, text extractors still see it.'], y=680) + 'EMC\n')
    add_page(pdf, content, {'Properties': Dictionary(L1=visible, L2=hidden)})
    save(pdf, pdf_dir / 'optional_content_layers.pdf')


def portfolio():
    pdf = new_pdf()
    add_page(pdf, text_ops(['This PDF is a portfolio (collection).', 'Viewers that support it list the attached files.']))
    for name, data, mime in (('lorem1.txt', lorem.encode(), 'text/plain'),
                             ('countryinfo.csv', (repo / 'data' / 'countryinfo.csv').read_bytes(), 'text/csv')):
        pdf.attachments[name] = pikepdf.AttachedFileSpec(pdf, data, filename=name, mime_type=mime, description=name)
    pdf.Root.Collection = Dictionary(Type=Name.Collection, View=Name.D, D=String('lorem1.txt'))
    save(pdf, pdf_dir / 'portfolio_collection.pdf')


def bitmap():
    """1-bit test shape; returns the image and its black pixel fraction."""
    image = Image.new('1', IMAGE_SIZE, 1)
    draw = ImageDraw.Draw(image)
    draw.rectangle([0, 0, IMAGE_SIZE[0] - 1, IMAGE_SIZE[1] - 1], outline=0, width=4)
    draw.ellipse([20, 15, 90, 85], fill=0)
    draw.rectangle([110, 20, 180, 40], fill=0)
    draw.rectangle([110, 60, 180, 80], fill=0)
    black = image.convert('L').histogram()[0] / (IMAGE_SIZE[0] * IMAGE_SIZE[1])
    return image, round(black, 4)


def g4(image):
    """CCITT Group 4 data of a 1-bit image, via a single-strip TIFF. libtiff codes 1-bits as black; mode '1' has 1 = white."""
    buffer = io.BytesIO()
    Image.eval(image.convert('L'), lambda v: 255 - v).convert('1').save(buffer, 'TIFF', compression='group4')
    tiff = Image.open(io.BytesIO(buffer.getvalue()))
    offsets, counts = tiff.tag_v2[TiffImagePlugin.STRIPOFFSETS], tiff.tag_v2[TiffImagePlugin.STRIPBYTECOUNTS]
    assert len(offsets) == 1, 'expected one strip'
    return buffer.getvalue()[offsets[0]:offsets[0] + counts[0]]


def jbig2_mmr(image):
    """Embedded JBIG2 stream (no file header): page information + immediate lossless generic region, MMR coded."""
    width, height = image.size
    def segment(number, kind, data):
        return struct.pack('>IBBBI', number, kind, 0, 1, len(data)) + data

    page_info = struct.pack('>IIIIBH', width, height, 0, 0, 1, 0)
    region = struct.pack('>IIIIB', width, height, 0, 0, 0) + bytes([1]) + g4(image)
    return segment(0, 48, page_info) + segment(1, 39, region) + segment(2, 49, b'')


def image_filters():
    image, black = bitmap()
    rgb = image.convert('RGB')
    jpx, dct = io.BytesIO(), io.BytesIO()
    rgb.save(jpx, 'JPEG2000')
    rgb.save(dct, 'JPEG', quality=90)
    width, height = IMAGE_SIZE
    gray1 = dict(Type=Name.XObject, Subtype=Name.Image, Width=width, Height=height, BitsPerComponent=1, ColorSpace=Name.DeviceGray)
    rgb8 = dict(Type=Name.XObject, Subtype=Name.Image, Width=width, Height=height, BitsPerComponent=8, ColorSpace=Name.DeviceRGB)
    pdf = new_pdf()
    images = {
        'CCITTFaxDecode (G4)': pdf.make_stream(g4(image), Dictionary(**gray1, Filter=Name.CCITTFaxDecode,
                                                                     DecodeParms=Dictionary(K=-1, Columns=width, Rows=height, BlackIs1=False))),
        'JBIG2Decode (MMR)': pdf.make_stream(jbig2_mmr(image), Dictionary(**gray1, Filter=Name.JBIG2Decode)),
        'JPXDecode': pdf.make_stream(jpx.getvalue(), Dictionary(**rgb8, Filter=Name.JPXDecode)),
        'DCTDecode': pdf.make_stream(dct.getvalue(), Dictionary(**rgb8, Filter=Name.DCTDecode)),
        'FlateDecode': pdf.make_stream(zlib.compress(rgb.tobytes(), 9), Dictionary(**rgb8, Filter=Name.FlateDecode)),
    }
    placements, content, xobjects = {}, '', {}
    for i, (label, stream) in enumerate(images.items()):
        x, y = 72 + (i % 2) * 260, 620 - (i // 2) * 160
        xobjects[f'Im{i}'] = stream
        content += f'q {width} 0 0 {height} {x} {y} cm /Im{i} Do Q\n' + text_ops([label], x=x, y=y - 16, size=10)
        placements[label] = {'x': x, 'y': y, 'width': width, 'height': height}
    add_page(pdf, content, {'XObject': Dictionary(**xobjects)})
    save(pdf, pdf_dir / 'image_filters_ccitt_jbig2_jpx_dct_flate.pdf')
    with pikepdf.open(pdf_dir / 'image_filters_ccitt_jbig2_jpx_dct_flate.pdf') as check:
        page = check.pages[0]
        for i, label in enumerate(images):
            if 'JBIG2' in label:
                continue  # needs jbig2dec: checked in the container
            decoded = pikepdf.PdfImage(page.Resources.XObject[f'/Im{i}']).as_pil_image().convert('L')
            fraction = sum(decoded.histogram()[:128]) / (width * height)
            assert abs(fraction - black) < 0.01, (label, fraction, black)
    return {'black fraction': black, 'page points = pixels at 72 dpi; origin bottom left': placements}


def object_streams():
    with pikepdf.open(lorem_pdf) as pdf:
        pdf.Root.Version = Name('/1.5')
        save(pdf, pdf_dir / 'object_streams_xref_stream.pdf', object_stream_mode=pikepdf.ObjectStreamMode.generate)
    raw = (pdf_dir / 'object_streams_xref_stream.pdf').read_bytes()
    assert b'/ObjStm' in raw and b'/XRef' in raw and b'\nxref\n' not in raw


def form_data():
    target = '../edge_case/pdf_acroform_fields.pdf'
    values = {'name': 'Kari Nordmann', 'consent': 'Yes'}
    fields = ' '.join(f'<< /T ({k}) /V {"/" + v if k == "consent" else f"({v})"} >>' for k, v in values.items())
    (pdf_dir / 'form_data.fdf').write_bytes(
        f'%FDF-1.2\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /FDF << /F ({target}) /Fields [ {fields} ] >> >>\nendobj\n'
        'trailer\n<< /Root 1 0 R >>\n%%EOF\n'.encode('latin-1'))
    (pdf_dir / 'form_data.xfdf').write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<xfdf xmlns="http://ns.adobe.com/xfdf/" xml:space="preserve">\n'
        f'  <f href="{target}"/>\n  <fields>\n'
        + ''.join(f'    <field name="{k}"><value>{v}</value></field>\n' for k, v in values.items())
        + '  </fields>\n</xfdf>\n')
    print('text/pdf/form_data.fdf, text/pdf/form_data.xfdf')


def recipient(kind):
    intermediate_key = serialization.load_pem_private_key((chain / 'intermediate_ca_key.pem').read_bytes(), None)
    intermediate = x509.load_pem_x509_certificate((chain / 'intermediate_ca_cert.pem').read_bytes())
    key = rsa.generate_private_key(65537, 2048) if kind == 'rsa' else ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'Test Files PDF Recipient ({kind.upper()})'),
                                     x509.NameAttribute(NameOID.EMAIL_ADDRESS, 'recipient@test-files.example')]))
            .issuer_name(intermediate.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=kind == 'rsa', data_encipherment=False,
                                         key_agreement=kind == 'ecdh', key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(intermediate.public_key()), critical=False)
            .sign(intermediate_key, hashes.SHA256()))
    cert_path, key_path = pdf_dir / f'encrypted_public_key_{kind}_recipient_cert.pem', pdf_dir / f'encrypted_public_key_{kind}_recipient_key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


def public_key_encryption():
    for kind in ('rsa', 'ecdh'):
        name = f'encrypted_public_key_{kind}_recipient.pdf'
        cert_path, key_path = recipient(kind)
        with open(lorem_pdf, 'rb') as source:
            writer = copy_into_new_writer(PdfFileReader(source))
            # pyHanko demands keyEncipherment for every key type; RFC 5480 gives EC recipients keyAgreement instead
            policy = RecipientEncryptionPolicy(ignore_key_usage=kind == 'ecdh')
            writer.encrypt_pubkey([load_cert_from_pemder(str(cert_path))], pdf_mac=False, policy=policy)
            with open(pdf_dir / name, 'wb') as target:
                writer.write(target)
        with open(pdf_dir / name, 'rb') as encrypted:
            reader = PdfFileReader(encrypted)
            assert reader.encrypted
            reader.decrypt_pubkey(SimpleEnvelopeKeyDecrypter.load(str(key_path), str(cert_path)))
            page = reader.root['/Pages']['/Kids'][0]
            contents = page['/Contents']
            data = b''.join(c.data for c in contents) if isinstance(contents, list) else contents.data
            assert b'Lorem ipsum' in data, name
        print(f'text/pdf/{name}')


def raw_pdf(objects, trailer_extra=''):
    """objects: bodies for objects 1..n (bytes or str); object 1 is the catalog."""
    out, offsets = b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f'{number} 0 obj\n'.encode() + (body.encode('latin-1') if isinstance(body, str) else body) + b'\nendobj\n'
    xref = len(out)
    out += f'xref\n0 {len(objects) + 1}\n0000000000 65535 f \n'.encode() + b''.join(f'{o:010d} 00000 n \n'.encode() for o in offsets)
    return out + f'trailer\n<< /Size {len(objects) + 1} /Root 1 0 R {trailer_extra}>>\nstartxref\n{xref}\n%%EOF\n'.encode()


def raw_stream(data, extra=''):
    data = data.encode('latin-1') if isinstance(data, str) else data
    return f'<< /Length {len(data)} {extra}>>\nstream\n'.encode() + data + b'\nendstream'


def link_pdf(label, action):
    content = text_ops([label, 'Click the box to trigger the action.'], y=700)
    return raw_pdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        raw_stream(content + '0 0 1 RG 2 w 66 640 480 90 re S\n'),
        f'<< /Type /Annot /Subtype /Link /Rect [66 640 546 730] /Border [0 0 0] /A {action} >>',
    ])


ACTIONS = {
    'pdf_action_gotor_unc_path.pdf': ('GoToR: opens \\\\example.invalid\\test_files\\remote.pdf (SMB, NTLM leak on Windows)',
                                      f'<< /S /GoToR /F << /Type /Filespec /F (\\\\\\\\{TARGET}\\\\test_files\\\\remote.pdf) >> /D [0 /Fit] /NewWindow true >>'),
    'pdf_action_submitform_url.pdf': (f'SubmitForm: posts the form as HTML to https://{TARGET}/test_files/submit',
                                      f'<< /S /SubmitForm /F << /FS /URL /F (https://{TARGET}/test_files/submit) >> /Flags 4 >>'),
    'pdf_action_importdata_unc_path.pdf': ('ImportData: reads form data from \\\\example.invalid\\test_files\\data.fdf',
                                           f'<< /S /ImportData /F << /Type /Filespec /F (\\\\\\\\{TARGET}\\\\test_files\\\\data.fdf) >> >>'),
    'pdf_uri_file_scheme_unc_host.pdf': (f'URI: file://{TARGET}/test_files/document.pdf (UNC path on Windows)',
                                         f'<< /S /URI /URI (file://{TARGET}/test_files/document.pdf) >>'),
}
BOMB_MIB = 100


def hostile():
    for name, (label, action) in ACTIONS.items():
        (edge / name).write_bytes(link_pdf(label, action))
    # page tree cycle: Pages 2 -> Pages 3 -> Pages 2
    (edge / 'pdf_page_tree_cycle.pdf').write_bytes(raw_pdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Pages /Parent 2 0 R /Kids [2 0 R] /Count 1 >>',
    ]))
    bomb = zlib.compressobj(9)
    data = b''.join(bomb.compress(b' ' * (1 << 20)) for _ in range(BOMB_MIB)) + bomb.flush()
    (edge / f'pdf_flate_bomb_content_{BOMB_MIB}mib.pdf').write_bytes(raw_pdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>',
        raw_stream(data, '/Filter /FlateDecode '),
    ]))
    (edge / 'pdf_stream_length_beyond_eof.pdf').write_bytes(raw_pdf([
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
        b'<< /Length 2147483647 >>\nstream\n' + text_ops(['Stream /Length is 2147483647.']).encode() + b'\nendstream',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ]))
    print('text/edge_case/pdf_*: actions, page tree cycle, Flate bomb, /Length past EOF')


PARSERS = {
    f'pikepdf {pikepdf.__version__} (libqpdf {pikepdf.__libqpdf_version__})':
        'import pikepdf; p = pikepdf.open(path); n = len(p.pages); t = sum(len(pg.Contents.read_bytes()) for pg in p.pages if "/Contents" in pg); '
        'r = f"opened, {n} page(s), {t} content bytes"',
    'pypdf': 'import pypdf; p = pypdf.PdfReader(path); n = len(p.pages); t = sum(len(pg.extract_text()) for pg in p.pages); '
             'r = f"opened, {n} page(s), {t} text characters"',
}


def outcome(path, code):
    try:
        proc = subprocess.run([sys.executable, '-c', f'import sys; path = sys.argv[1]; {code}; print(r)', str(path)],
                              capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return f'timeout > {TIMEOUT} s'
    if proc.returncode:
        last = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else f'exit {proc.returncode}'
        return {'error': last.replace(str(repo) + '/', '')[:200]}
    return proc.stdout.strip()


def main():
    layers()
    portfolio()
    filters = image_filters()
    object_streams()
    form_data()
    public_key_encryption()
    hostile()
    expected_path = edge / 'expected.json'
    expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}
    hostile_files = [*ACTIONS, 'pdf_page_tree_cycle.pdf', f'pdf_flate_bomb_content_{BOMB_MIB}mib.pdf', 'pdf_stream_length_beyond_eof.pdf']
    for name in hostile_files:
        entry = expected.setdefault(f'text/edge_case/{name}', {})
        entry.update({label: outcome(edge / name, code) for label, code in PARSERS.items()})
        print(name, entry)
    expected['text/pdf/image_filters_ccitt_jbig2_jpx_dct_flate.pdf'] = filters
    expected_path.write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
