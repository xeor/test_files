#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow>=11.3", "pillow-heif", "c2pa-python", "cryptography"]
# ///
# c2pa/: C2PA manifests signed with a key issued by crypto/certificate/chain's intermediate CA: valid capture, AI-generated
#   (trainedAlgorithmicMedia), edit with the valid file as parent ingredient, tampered pixels, tampered signature, stripped.
#   Validation with the test root as trust anchor in expected.json. Signatures and claim times change on every run.
# per_container/: the same EXIF (MakerNote, GPS Oslo) and XMP in JPEG, PNG, WebP, AVIF, HEIC and TIFF; IPTC in JPEG and TIFF.
# xmp_1mib_*: 1 MiB XMP (Photoshop DocumentAncestors bloat) as JPEG Extended XMP and as PNG iTXt.
# motion_photo_*: Google Motion Photo (JPEG + MP4 trailer, Container:Directory XMP).
import datetime
import hashlib
import io
import json
import struct
import uuid
from pathlib import Path

import c2pa
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image, ImageDraw, ImageFont, TiffImagePlugin
from PIL.PngImagePlugin import PngInfo
from pillow_heif import register_heif_opener

register_heif_opener()
out = Path(__file__).resolve().parent.parent
root = out.parent.parent
chain = root / 'crypto' / 'certificate' / 'chain'
c2pa_dir, per_container = out / 'c2pa', out / 'per_container'
OSLO = (59.9133, 10.7389, 23.0)
expected = {}


def scene(text, size=(320, 240), colour=(40, 90, 160)):
    image = Image.new('RGB', size, colour)
    draw = ImageDraw.Draw(image)
    draw.rectangle((20, 20, size[0] - 20, size[1] - 20), outline=(255, 255, 255), width=4)
    draw.text((size[0] / 2, size[1] / 2), text, font=ImageFont.load_default(24), fill=(255, 255, 255), anchor='mm')
    return image


def jpeg_bytes(image, **kwargs):
    buffer = io.BytesIO()
    image.save(buffer, 'JPEG', quality=90, **kwargs)
    return buffer.getvalue()


def insert_segments(jpeg, segments):
    """Insert APPn segments after the existing APPn segments."""
    i = 2
    while jpeg[i] == 0xFF and 0xE0 <= jpeg[i + 1] <= 0xEF:
        i += 2 + struct.unpack('>H', jpeg[i + 2:i + 4])[0]
    return jpeg[:i] + b''.join(segments) + jpeg[i:]


def segment(marker, payload):
    assert len(payload) + 2 <= 0xFFFF, len(payload)
    return bytes([0xFF, marker]) + struct.pack('>H', len(payload) + 2) + payload


# --- C2PA ---

def signer_credentials():
    """EC P-256 signer issued by the test intermediate; kept between runs so only the signatures change."""
    cert_path, key_path = c2pa_dir / 'c2pa_signer_fullchain.pem', c2pa_dir / 'c2pa_signer_key.pem'
    if not cert_path.exists():
        issuer_cert = x509.load_pem_x509_certificate((chain / 'intermediate_ca_cert.pem').read_bytes())
        issuer_key = serialization.load_pem_private_key((chain / 'intermediate_ca_key.pem').read_bytes(), None)
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test Files C2PA Signer'),
                                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'test_files')]))
                .issuer_name(issuer_cert.subject).public_key(key.public_key()).serial_number(0xC2FA0001)
                .not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC))
                .not_valid_after(datetime.datetime(2126, 1, 1, tzinfo=datetime.UTC))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()), critical=False)
                .sign(issuer_key, hashes.SHA256()))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + issuer_cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path.read_bytes(), key_path.read_bytes()


def created(source_type):
    return [{'action': 'c2pa.created', 'digitalSourceType': f'http://cv.iptc.org/newscodes/digitalsourcetype/{source_type}'}]


def sign(signer, source, dest, title, actions, parent=None):
    builder = c2pa.Builder({'claim_generator_info': [{'name': 'test_files provenance.py', 'version': '1'}], 'title': title,
                            'assertions': [{'label': 'c2pa.actions', 'data': {'actions': actions}}]})
    if parent is not None:
        with open(parent, 'rb') as stream:
            builder.add_ingredient({'title': parent.name, 'relationship': 'parentOf', 'label': 'parent'}, 'image/jpeg', stream)
    builder.sign_file(source, dest, signer)


def validation(path, context):
    try:
        reader = c2pa.Reader.try_create(str(path), context=context)
    except c2pa.C2paError as error:
        return {'error': str(error).split('\n')[0][:200]}
    if reader is None:
        return {'manifest': None}
    active = reader.get_active_manifest() or {}
    results = reader.get_validation_results() or {}
    codes = {kind: sorted({entry['code'] for entry in results.get('activeManifest', {}).get(kind, [])}) for kind in ('failure', 'success')}
    actions = [a.get('action') for assertion in active.get('assertions', []) if assertion.get('label', '').startswith('c2pa.actions')
               for a in assertion['data'].get('actions', [])]
    return {'state': reader.get_validation_state(), **codes, 'title': active.get('title'), 'actions': actions,
            'ingredients': [i.get('title') for i in active.get('ingredients', [])],
            'signer': (active.get('signature_info') or {}).get('common_name')}


def c2pa_files():
    c2pa_dir.mkdir(exist_ok=True)
    certs, key = signer_credentials()
    signer = c2pa.Signer.from_info(c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256, certs, key, None))
    work = c2pa_dir / '_unsigned'
    work.mkdir(exist_ok=True)
    (work / 'capture.jpg').write_bytes(jpeg_bytes(scene('C2PA capture')))
    scene('C2PA capture').save(work / 'capture.png', optimize=True)
    (work / 'generated.jpg').write_bytes(jpeg_bytes(scene('AI generated', colour=(120, 40, 140))))
    (work / 'edited.jpg').write_bytes(jpeg_bytes(scene('C2PA capture').crop((0, 0, 240, 180))))

    valid = c2pa_dir / 'c2pa_valid_capture.jpg'
    sign(signer, work / 'capture.jpg', valid, 'capture', created('digitalCapture'))
    sign(signer, work / 'capture.png', c2pa_dir / 'c2pa_valid_capture.png', 'capture', created('digitalCapture'))
    sign(signer, work / 'generated.jpg', c2pa_dir / 'c2pa_ai_generated_trained_algorithmic_media.jpg', 'generated',
         created('trainedAlgorithmicMedia'))
    sign(signer, work / 'edited.jpg', c2pa_dir / 'c2pa_cropped_with_parent_ingredient.jpg', 'cropped',
         [{'action': 'c2pa.opened', 'parameters': {'ingredientIds': ['parent']}}, {'action': 'c2pa.cropped'}], parent=valid)
    for name in ('capture.jpg', 'capture.png', 'generated.jpg', 'edited.jpg'):
        (work / name).unlink()
    work.rmdir()

    data = bytearray(valid.read_bytes())
    sos = data.rindex(b'\xff\xda')
    middle = (sos + len(data)) // 2
    data[middle] ^= 0x01  # one bit in the entropy-coded scan
    (c2pa_dir / 'c2pa_tampered_pixels.jpg').write_bytes(bytes(data))
    data = bytearray(valid.read_bytes())
    cbor = data.index(b'cbor', data.index(b'c2pa.signature'))
    box_end = cbor - 4 + struct.unpack('>I', data[cbor - 4:cbor])[0]
    data[box_end - 10] ^= 0xFF  # inside the 64-byte ES256 signature that ends the COSE_Sign1 array
    (c2pa_dir / 'c2pa_tampered_signature.jpg').write_bytes(bytes(data))
    with Image.open(valid) as image:
        (c2pa_dir / 'c2pa_stripped_reencoded.jpg').write_bytes(jpeg_bytes(image))

    trust = c2pa.Context.from_dict({'trust': {'trust_anchors': (chain / 'root_ca_cert.pem').read_text()},
                                    'verify': {'verify_trust': True}})
    untrusted = c2pa.Context.from_dict({'verify': {'verify_trust': True}})
    for path in sorted(c2pa_dir.glob('*.*')):
        if path.suffix in ('.jpg', '.png'):
            expected[f'c2pa/{path.name}'] = {'trust anchor: test root CA': validation(path, trust),
                                             'no trust anchor': validation(path, untrusted).get('state')}


# --- EXIF / XMP / IPTC per container ---

def exif():
    def dms(value):
        value = abs(value)
        degrees, minutes = int(value), int(value * 60) % 60
        return (TiffImagePlugin.IFDRational(degrees, 1), TiffImagePlugin.IFDRational(minutes, 1),
                TiffImagePlugin.IFDRational(round((value * 3600) % 60 * 100), 100))
    data = Image.Exif()
    data[0x010F], data[0x0110], data[0x013B], data[0x8298] = 'test_files', 'Metadata Camera 1', 'Test Files', 'CC0 test_files'
    data[0x0131], data[0x0132] = 'provenance.py', '2013:06:24 12:00:00'
    sub = data.get_ifd(0x8769)
    sub[0x9003] = sub[0x9004] = '2013:06:24 12:00:00'
    sub[0x9000], sub[0xA000], sub[0xA001] = b'0232', b'0100', 1
    sub[0xA431] = 'TF-SERIAL-0001'  # BodySerialNumber
    entries = [(0x0001, 2, b'TF-0001\0'), (0x0002, 2, b'firmware 1.0\0')]
    body = struct.pack('<H', len(entries))
    blob_offset = 10 + 2 + 12 * len(entries) + 4
    blobs = b''
    for tag, kind, value in entries:
        body += struct.pack('<HHI', tag, kind, len(value)) + struct.pack('<I', blob_offset + len(blobs))
        blobs += value
    sub[0x927C] = b'TESTFILES\0' + body + b'\0\0\0\0' + blobs  # MakerNote: header + IFD, offsets from MakerNote start
    gps = data.get_ifd(0x8825)
    gps[0x0000] = b'\x02\x03\x00\x00'
    gps[0x0001], gps[0x0002] = 'N', dms(OSLO[0])
    gps[0x0003], gps[0x0004] = 'E', dms(OSLO[1])
    gps[0x0005], gps[0x0006] = b'\x00', TiffImagePlugin.IFDRational(round(OSLO[2] * 10), 10)
    return data


XMP = ('<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>\n<x:xmpmeta xmlns:x="adobe:ns:meta/">'
       '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about=""'
       ' xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/"'
       ' xmlns:exif="http://ns.adobe.com/exif/1.0/" photoshop:City="Oslo" photoshop:Country="Norway"'
       ' exif:GPSLatitude="59,54.798N" exif:GPSLongitude="10,44.334E">'
       '<dc:title><rdf:Alt><rdf:li xml:lang="x-default">test_files metadata in every container</rdf:li></rdf:Alt></dc:title>'
       '<dc:creator><rdf:Seq><rdf:li>Test Files</rdf:li></rdf:Seq></dc:creator>{extra}'
       '</rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end="w"?>')


def iptc():
    def dataset(number, value):
        return b'\x1c\x02' + bytes([number]) + struct.pack('>H', len(value)) + value
    records = (dataset(0, b'\x00\x04') + dataset(5, b'test_files IPTC') + dataset(25, b'test') + dataset(25, b'metadata')
               + dataset(80, b'Test Files') + dataset(90, b'Oslo') + dataset(101, b'Norway') + dataset(116, b'CC0 test_files')
               + dataset(120, b'Caption: same metadata in every container'))
    return records


def photoshop_irb(records):
    resource = b'8BIM' + struct.pack('>H', 0x0404) + b'\0\0' + struct.pack('>I', len(records)) + records
    return b'Photoshop 3.0\0' + resource + b'\0' * (len(records) % 2)


def ifd_bytes(entries, offset):
    ifd = TiffImagePlugin.ImageFileDirectory_v2()
    for tag, (kind, value) in entries.items():
        ifd[tag] = value
        if kind is not None:
            ifd.tagtype[tag] = kind
    return ifd.tobytes(offset)


def tiff_with_exif(image, xmp, iptc_records):
    """Uncompressed RGB TIFF with Exif and GPS sub-IFDs (Pillow's TIFF writer drops sub-IFDs).
    Layout: header, IFD0, pixels, Exif IFD, GPS IFD. Pillow writes StripOffsets relative to the end of IFD0."""
    source = exif()
    pixels = image.tobytes()
    width, height = image.size

    def ifd0(exif_offset, gps_offset):
        return ifd_bytes({256: (4, width), 257: (4, height), 258: (3, (8, 8, 8)), 259: (3, 1), 262: (3, 2), 273: (4, 0),
                          277: (3, 3), 278: (4, height), 279: (4, len(pixels)), 284: (3, 1), 700: (1, xmp), 33723: (7, iptc_records), 282: (5, 72), 283: (5, 72), 296: (3, 2),
                          34665: (4, exif_offset), 34853: (4, gps_offset),
                          **{tag: (None, value) for tag, value in source.items() if tag not in (0x8769, 0x8825)}}, 8)

    exif_offset = 8 + len(ifd0(0, 0)) + len(pixels)
    exif_offset += exif_offset % 2
    exif_ifd = ifd_bytes({tag: (7 if tag in (0x927C, 0x9000, 0xA000) else None, value) for tag, value in source.get_ifd(0x8769).items()}, exif_offset)
    gps_offset = exif_offset + len(exif_ifd) + len(exif_ifd) % 2
    gps_ifd = ifd_bytes({tag: (1 if tag == 0 else None, value) for tag, value in source.get_ifd(0x8825).items()}, gps_offset)
    head = b'II*\0' + struct.pack('<I', 8) + ifd0(exif_offset, gps_offset) + pixels
    head += b'\0' * (exif_offset - len(head))
    return head + exif_ifd + b'\0' * (len(exif_ifd) % 2) + gps_ifd


def per_container_files():
    per_container.mkdir(exist_ok=True)
    image = scene('EXIF GPS XMP', colour=(30, 110, 60))
    exif_bytes, xmp = exif().tobytes(), XMP.format(extra='').encode()
    jpeg = jpeg_bytes(image, exif=exif_bytes, xmp=xmp)
    (per_container / 'exif_xmp_iptc_gps.jpg').write_bytes(insert_segments(jpeg, [segment(0xED, photoshop_irb(iptc()))]))
    info = PngInfo()
    info.add_itxt('XML:com.adobe.xmp', xmp.decode())
    image.save(per_container / 'exif_xmp_gps.png', exif=exif_bytes, pnginfo=info)
    image.save(per_container / 'exif_xmp_gps.webp', exif=exif_bytes, xmp=xmp, quality=90)
    image.save(per_container / 'exif_xmp_gps.avif', exif=exif_bytes, xmp=xmp, quality=80)
    image.save(per_container / 'exif_xmp_gps.heic', exif=exif_bytes, xmp=xmp, quality=80)
    (per_container / 'exif_xmp_iptc_gps.tif').write_bytes(tiff_with_exif(image, xmp, iptc()))
    for path in sorted(per_container.iterdir()):
        with Image.open(path) as check:
            found = check.getexif()
            gps = found.get_ifd(0x8825)
            expected[f'per_container/{path.name}'] = {
                'Pillow': {'format': check.format, 'Make': found.get(0x010F), 'GPS': bool(gps.get(2)),
                           'MakerNote bytes': len(found.get_ifd(0x8769).get(0x927C, b'')),
                           'XMP': b'photoshop:City="Oslo"' in (check.info.get('xmp') or b'') if isinstance(check.info.get('xmp'), bytes)
                           else 'photoshop:City="Oslo"' in str(check.info.get('xmp') or check.info.get('XML:com.adobe.xmp') or '')}}


# --- 1 MiB XMP ---

def big_xmp():
    ancestors = ''.join(f'<rdf:li>xmp.did:{uuid.UUID(bytes=hashlib.md5(str(i).encode()).digest())}</rdf:li>' for i in range(22000))
    extended = XMP.format(extra=f'<photoshop:DocumentAncestors><rdf:Bag>{ancestors}</rdf:Bag></photoshop:DocumentAncestors>').encode()
    assert len(extended) > 1 << 20
    guid = hashlib.md5(extended).hexdigest().upper().encode()
    main = XMP.format(extra='').replace(' photoshop:City', f' xmlns:xmpNote="http://ns.adobe.com/xmp/note/" xmpNote:HasExtendedXMP="{guid.decode()}" photoshop:City', 1).encode()
    chunk = 65400
    segments = [segment(0xE1, b'http://ns.adobe.com/xap/1.0/\0' + main)]
    for offset in range(0, len(extended), chunk):
        segments.append(segment(0xE1, b'http://ns.adobe.com/xmp/extension/\0' + guid + struct.pack('>II', len(extended), offset)
                                + extended[offset:offset + chunk]))
    image = scene('1 MiB XMP', colour=(90, 90, 90))
    (out / 'xmp_1mib_extended_xmp.jpg').write_bytes(insert_segments(jpeg_bytes(image), segments))
    info = PngInfo()
    info.add_itxt('XML:com.adobe.xmp', extended.decode(), zip=False)
    image.save(out / 'xmp_1mib_itxt.png', pnginfo=info)
    expected['xmp_1mib_extended_xmp.jpg'] = {'extended XMP bytes': len(extended), 'APP1 segments': len(segments), 'GUID': guid.decode(),
                                             'DocumentAncestors': 22000}
    expected['xmp_1mib_itxt.png'] = {'iTXt XMP bytes': len(extended)}


# --- Motion Photo ---

def motion_photo():
    video = (root / 'video' / 'type' / 'testsrc_320x240_2s_h264_aac.mp4').read_bytes()
    xmp = ('<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
           '<rdf:Description rdf:about="" xmlns:GCamera="http://ns.google.com/photos/1.0/camera/"'
           ' xmlns:Container="http://ns.google.com/photos/1.0/container/" xmlns:Item="http://ns.google.com/photos/1.0/container/item/"'
           ' GCamera:MotionPhoto="1" GCamera:MotionPhotoVersion="1" GCamera:MotionPhotoPresentationTimestampUs="1000000">'
           '<Container:Directory><rdf:Seq>'
           '<rdf:li rdf:parseType="Resource"><Container:Item Item:Mime="image/jpeg" Item:Semantic="Primary" Item:Length="0" Item:Padding="0"/></rdf:li>'
           f'<rdf:li rdf:parseType="Resource"><Container:Item Item:Mime="video/mp4" Item:Semantic="MotionPhoto" Item:Length="{len(video)}" Item:Padding="0"/></rdf:li>'
           '</rdf:Seq></Container:Directory></rdf:Description></rdf:RDF></x:xmpmeta>')
    still = jpeg_bytes(scene('Motion Photo still', colour=(160, 80, 30)), xmp=xmp.encode())
    (out / 'motion_photo_jpeg_with_mp4_trailer.jpg').write_bytes(still + video)
    expected['motion_photo_jpeg_with_mp4_trailer.jpg'] = {'still bytes': len(still), 'mp4 offset': len(still), 'mp4 bytes': len(video),
                                                          'mp4 source': 'video/type/testsrc_320x240_2s_h264_aac.mp4'}


if __name__ == '__main__':
    for step in (c2pa_files, per_container_files, big_xmp, motion_photo):
        step()
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print(json.dumps(expected, indent=1))
