#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["py7zr", "pycdlib", "cabarchive"]
# ///
# EICAR in more carriers (antivirus/carrier/) and the EICAR spec edge cases (antivirus/spec/), plus harmless detection-pipeline tests
# (detection/: testmyids, YARA, ClamAV and Sigma rules with matching files). RAR and the scanner results come from the container:
#   _script/container.sh scanner_test
import base64
import io
import os
import struct
import sys
import tarfile
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import py7zr
import pycdlib
from cabarchive import CabArchive, CabFile

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root.parent / '_script'))
from cfb import cfb  # noqa: E402

carrier, spec, detection = root / 'antivirus/carrier', root / 'antivirus/spec', root / 'detection'
# Assembled from parts so this script is not itself detected
EICAR = ('X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*').encode()
MTIME = 1372032000
DATE = (2013, 6, 24, 0, 0, 0)
PACKAGE_CLSID = uuid.UUID('0003000c-0000-0000-c000-000000000046').bytes_le


def zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(zipfile.ZipInfo(name, DATE), data)
    return buffer.getvalue()


def write_7z(path):
    with tempfile.TemporaryDirectory() as work:
        source = Path(work) / 'eicar.com'
        source.write_bytes(EICAR)
        os.utime(source, (MTIME, MTIME))
        with py7zr.SevenZipFile(path, 'w') as archive:
            archive.write(source, 'eicar.com')


def write_tar(path):
    with tarfile.open(path, 'w', format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo('eicar.com')
        info.size, info.mtime, info.mode = len(EICAR), MTIME, 0o644
        archive.addfile(info, io.BytesIO(EICAR))


def write_iso(path):
    real_time = time.time
    time.time = lambda: MTIME  # pycdlib stamps volume and record dates with time.time()
    try:
        iso = pycdlib.PyCdlib()
        iso.new(interchange_level=3, joliet=3, rock_ridge='1.09', vol_ident='EICAR_TEST')
        iso.add_fp(io.BytesIO(EICAR), len(EICAR), '/EICAR.COM;1', joliet_path='/eicar.com', rr_name='eicar.com')
        iso.write(str(path))
        iso.close()
    finally:
        time.time = real_time


def write_cab(path):
    cab = CabArchive()
    cab['eicar.com'] = CabFile(EICAR, mtime=datetime(2013, 6, 24, tzinfo=timezone.utc).replace(tzinfo=None))
    path.write_bytes(cab.save())


def ole_package(name, data):
    # [MS-OLEDS] OLE1 Package in the \x01Ole10Native stream, as Word embeds a file
    temp_path = f'C:\\Users\\test\\AppData\\Local\\Temp\\{name}'.encode() + b'\0'
    native = (struct.pack('<H', 2) + name.encode() + b'\0' + f'C:\\Users\\test\\{name}'.encode() + b'\0' + struct.pack('<HH', 0, 3)
              + struct.pack('<I', len(temp_path)) + temp_path + struct.pack('<I', len(data)) + data)
    return cfb({'\x01Ole10Native': struct.pack('<I', len(native)) + native}, root_clsid=PACKAGE_CLSID)


def write_docx(path):
    w = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
    r = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
    parts = [
        ('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
         '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         '<Default Extension="xml" ContentType="application/xml"/>'
         '<Default Extension="bin" ContentType="application/vnd.openxmlformats-officedocument.oleObject"/>'
         '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
         '</Types>'),
        ('_rels/.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
         '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         f'<Relationship Id="rId1" Type="{r}/officeDocument" Target="word/document.xml"/></Relationships>'),
        ('word/document.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
         f'<w:document xmlns:w="{w}" xmlns:r="{r}" xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:v="urn:schemas-microsoft-com:vml">'
         '<w:body><w:p><w:r><w:t>Embedded EICAR package object (antivirus test file).</w:t></w:r></w:p>'
         '<w:p><w:r><w:object><v:shape id="_x0000_i1025" style="width:60pt;height:40pt"/>'
         '<o:OLEObject Type="Embed" ProgID="Package" ShapeID="_x0000_i1025" DrawAspect="Icon" ObjectID="_1" r:id="rId1"/>'
         '</w:object></w:r></w:p></w:body></w:document>'),
        ('word/_rels/document.xml.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
         '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         f'<Relationship Id="rId1" Type="{r}/oleObject" Target="embeddings/oleObject1.bin"/></Relationships>'),
        ('word/embeddings/oleObject1.bin', ole_package('eicar.com', EICAR)),
    ]
    path.write_bytes(zip_bytes([(name, data if isinstance(data, bytes) else data.encode()) for name, data in parts]))


def write_pdf(path):
    objects = [
        b'<< /Type /Catalog /Pages 3 0 R /Names << /EmbeddedFiles 2 0 R >> /PageMode /UseAttachments >>',
        b'<< /Names [(eicar.com) 5 0 R] >>',
        b'<< /Type /Pages /Kids [4 0 R] /Count 1 >>',
        b'<< /Type /Page /Parent 3 0 R /MediaBox [0 0 200 200] >>',
        b'<< /Type /Filespec /F (eicar.com) /UF (eicar.com) /Desc (EICAR antivirus test file) /EF << /F 6 0 R >> >>',
        b'<< /Type /EmbeddedFile /Subtype /application#2Foctet-stream /Params << /Size %d >> /Length %d >>\nstream\n' % (len(EICAR), len(EICAR))
        + EICAR + b'\nendstream',
    ]
    out = bytearray(b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n')
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b'%d 0 obj\n' % number + body + b'\nendobj\n'
    xref = len(out)
    out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objects) + 1)
    out += b''.join(b'%010d 00000 n \n' % offset for offset in offsets)
    out += b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objects) + 1, xref)
    path.write_bytes(bytes(out))


def write_eml(path):
    encoded = base64.b64encode(EICAR).decode()
    path.write_bytes((
        'From: Test Sender <sender@test-files.example>\r\nTo: Test Recipient <recipient@test-files.example>\r\n'
        'Subject: EICAR attachment test\r\nDate: Mon, 24 Jun 2013 00:00:00 +0000\r\nMessage-ID: <eicar.1@test-files.example>\r\n'
        'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="eicar-boundary"\r\n\r\n'
        '--eicar-boundary\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nThe EICAR test file is attached.\r\n'
        '--eicar-boundary\r\nContent-Type: application/octet-stream; name="eicar.com"\r\nContent-Transfer-Encoding: base64\r\n'
        f'Content-Disposition: attachment; filename="eicar.com"\r\n\r\n{encoded}\r\n--eicar-boundary--\r\n').encode())


def write_nested(path, levels):
    data, name = EICAR, 'eicar.com'
    for level in range(1, levels + 1):
        data, name = zip_bytes([(name, data)]), f'level_{level:02d}.zip'
    path.write_bytes(data)


def write_spec():
    # EICAR spec: the file starts with the 68 characters, may be followed by whitespace (space, tab, CR, LF, Ctrl-Z) up to 128 bytes total
    cases = {
        'eicar_whitespace_to_128_bytes.com': EICAR + b' \t\r\n\x1a' + b' ' * (128 - len(EICAR) - 5),
        'eicar_whitespace_to_129_bytes.com': EICAR + b' ' * (129 - len(EICAR)),
        'eicar_trailing_data.com': EICAR + b'\nnot whitespace: anything after the string breaks the spec\n',
        'eicar_leading_byte.com': b' ' + EICAR,
        'eicar_lowercase.com': EICAR.lower(),
    }
    for name, data in cases.items():
        (spec / name).write_bytes(data)


TESTMYIDS = 'uid=0(root) gid=0(root) groups=0(root)'
YARA = '''rule test_files_canary
{
    meta:
        description = "test_files detection pipeline test: matches detection/yara/match.txt"
        author = "test_files"
    strings:
        // the canary as hex, so this rule file does not match itself
        $canary = { 54 45 53 54 2D 46 49 4C 45 53 2D 44 45 54 45 43 54 49 4F 4E 2D 43 41 4E 41 52 59 2D 37 66 33 61 }
    condition:
        $canary at 38 and filesize < 4KB
}
'''
CANARY_TEXT = 'harmless file for detection pipelines\nTEST-FILES-DETECTION-CANARY-7f3a\n'
SIGMA = '''title: test_files canary command line
id: 8c2d7c1e-3f4a-4b6e-9d1a-0c5b7e2f9a11
status: test
description: Matches the harmless canary process in detection/sigma/match.jsonl
author: test_files
date: 2026-12-21
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith: '/echo'
        CommandLine|contains: 'TEST-FILES-DETECTION-CANARY-7f3a'
    condition: selection
falsepositives:
    - none, the canary is unique
level: low
'''


def write_detection():
    for sub in ('yara', 'clamav', 'sigma'):
        (detection / sub).mkdir(parents=True, exist_ok=True)
    (detection / 'testmyids.txt').write_text(TESTMYIDS + '\n')
    body = TESTMYIDS + '\n'
    (detection / 'testmyids_http_response.txt').write_bytes(
        f'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n\r\n{body}'.encode())
    (detection / 'yara/test_files.yar').write_text(YARA)
    (detection / 'yara/match.txt').write_text(CANARY_TEXT)
    (detection / 'yara/no_match.txt').write_text('harmless file without the canary\n')
    match = CANARY_TEXT.encode()
    import hashlib
    (detection / 'clamav/match.txt').write_bytes(match)
    (detection / 'clamav/test_files.ndb').write_text(
        f'TestFiles.Canary.Body-1:0:*:{b"TEST-FILES-DETECTION-CANARY-7f3a".hex()}\n')
    (detection / 'clamav/test_files.hdb').write_text(f'{hashlib.md5(match).hexdigest()}:{len(match)}:TestFiles.Canary.Hash-1\n')
    (detection / 'sigma/test_files_canary.yml').write_text(SIGMA)
    (detection / 'sigma/match.jsonl').write_text(
        '{"Image": "/usr/bin/echo", "CommandLine": "echo TEST-FILES-DETECTION-CANARY-7f3a", "User": "dev", "ProcessId": 4242}\n'
        '{"Image": "/usr/bin/ls", "CommandLine": "ls -la", "User": "dev", "ProcessId": 4243}\n')


if __name__ == '__main__':
    for directory in (carrier, spec):
        directory.mkdir(parents=True, exist_ok=True)
    write_7z(carrier / 'eicar.7z')
    write_tar(carrier / 'eicar.tar')
    write_iso(carrier / 'eicar.iso')
    write_cab(carrier / 'eicar.cab')
    write_docx(carrier / 'eicar_ole_package.docx')
    write_pdf(carrier / 'eicar_attachment.pdf')
    write_eml(carrier / 'eicar_base64_attachment.eml')
    write_nested(carrier / 'eicar_nested_10_zip.zip', 10)
    write_spec()
    write_detection()
