#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pyzipper"]
# ///
import gzip
import io
import os
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pyzipper

root = Path(__file__).resolve().parent.parent
antivirus = root / 'antivirus'
spam = root / 'spam'
antivirus.mkdir(exist_ok=True)
spam.mkdir(exist_ok=True)

# Assembled from parts so this script is not itself detected
EICAR = ('X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*').encode()
GTUBE = 'XJS*C4JDBQADN1.NSBN3*2IDNEN*' + 'GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X'
password = b'p4ssw0rd'
date = (2013, 6, 24, 0, 0, 0)


def zip_bytes(name, data):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(zipfile.ZipInfo(name, date), data)
    return buffer.getvalue()


(antivirus / 'eicar.com').write_bytes(EICAR)
(antivirus / 'eicar.com.txt').write_bytes(EICAR)
(antivirus / 'eicar_trailing_newline.com').write_bytes(EICAR + b'\n')
(antivirus / 'eicar_com.zip').write_bytes(zip_bytes('eicar.com', EICAR))
(antivirus / 'eicar_com_nested_zip_in_zip.zip').write_bytes(zip_bytes('eicar_com.zip', zip_bytes('eicar.com', EICAR)))
(antivirus / 'eicar.com.gz').write_bytes(gzip.compress(EICAR, mtime=0))

with tarfile.open(antivirus / 'eicar.tar.gz', 'w:gz', format=tarfile.PAX_FORMAT) as archive:
    info = tarfile.TarInfo('eicar.com')
    info.size, info.mtime, info.mode = len(EICAR), 1372032000, 0o644
    archive.addfile(info, io.BytesIO(EICAR))

zipcrypto = antivirus / 'eicar_com_zipcrypto_p4ssw0rd.zip'
zipcrypto.unlink(missing_ok=True)
os.utime(antivirus / 'eicar.com', (1372032000, 1372032000))
subprocess.run(['zip', '-q', '-j', '-X', '-P', password.decode(), zipcrypto, antivirus / 'eicar.com'], check=True)

with pyzipper.AESZipFile(antivirus / 'eicar_com_aes256_p4ssw0rd.zip', 'w', compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as archive:
    archive.setpassword(password)
    archive.writestr(archive.zipinfo_cls('eicar.com', date), EICAR)


def email(subject, body):
    return (
        'From: Test Sender <sender@example.com>\r\n'
        'To: Test Recipient <recipient@example.com>\r\n'
        f'Subject: {subject}\r\n'
        'Date: Mon, 24 Jun 2013 00:00:00 +0000\r\n'
        'Message-ID: <test-files@example.com>\r\n'
        'MIME-Version: 1.0\r\n'
        'Content-Type: text/plain; charset=us-ascii\r\n'
        '\r\n'
        f'{body}\r\n'
    )


(spam / 'gtube.eml').write_text(email('GTUBE spam test', f'This is the GTUBE spam test string.\r\n\r\n{GTUBE}'), newline='')
(spam / 'gtube.txt').write_text(GTUBE + '\n')
