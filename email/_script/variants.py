#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["dkimpy", "authres"]
# ///
# Transport encodings and mailbox variants: ARC, uuencode, yEnc, SMTPUTF8, broken quoted-printable, mboxrd, Maildir.
# ARC uses the DKIM key in email/message (selector test-files, domain example.com).
import binascii
import shutil
import zlib
from pathlib import Path

import dkim

root = Path(__file__).resolve().parent.parent
repo = root.parent
message_dir, mailbox_dir = root / 'message', root / 'mailbox'
lorem = (repo / 'archive_compressed' / '_sourcefiles' / 'lorem1.txt').read_text()
DATE = 'Mon, 24 Jun 2013 12:00:00 +0000'


def headers(subject, number, extra=''):
    return (f'From: Jane Doe <jane.doe@example.com>\r\nTo: John Doe <john.doe@test-files.example>\r\nSubject: {subject}\r\n'
            f'Date: {DATE}\r\nMessage-ID: <variants-{number}@example.com>\r\nMIME-Version: 1.0\r\n{extra}')


def crlf(text):
    return text.replace('\r\n', '\n').replace('\n', '\r\n')


# ARC: a forwarding hop (mailing list) seals the message after DKIM passed at the first hop
arc_raw = (headers('ARC sealed by a mailing list', 1, 'Content-Type: text/plain; charset=utf-8\r\n')
           + 'Authentication-Results: lists.example.com; dkim=pass header.d=example.com header.s=test-files; spf=pass smtp.mailfrom=example.com\r\n'
           + '\r\n' + crlf(lorem)).encode()
key = (message_dir / 'dkim_private_key.pem').read_bytes()
arc = dkim.arc_sign(arc_raw, b'test-files', b'example.com', key, b'lists.example.com',
                    include_headers=[b'From', b'To', b'Subject', b'Date', b'Message-ID'], timestamp='1372075200')
(message_dir / 'arc_sealed_mailing_list.eml').write_bytes(b''.join(arc) + arc_raw)

# uuencode in the body, the pre-MIME way
uu = 'begin 644 lorem.txt\r\n'
data = lorem.encode()
for i in range(0, len(data), 45):
    uu += binascii.b2a_uu(data[i:i + 45]).decode().rstrip('\n') + '\r\n'
uu += '`\r\nend\r\n'
(message_dir / 'uuencode_body_attachment.eml').write_bytes(
    (headers('uuencoded attachment in the body', 2, 'Content-Type: text/plain; charset=us-ascii\r\n') + '\r\nSee attachment.\r\n\r\n' + uu).encode())


# yEnc (Usenet binaries)
def yenc(payload, name, line=128):
    out, column = bytearray(), 0
    for byte in payload:
        value = (byte + 42) % 256
        if value in (0, 10, 13, 61) or (value in (9, 32, 46) and column in (0, line - 1)):
            out += bytes([61, (value + 64) % 256])
            column += 2
        else:
            out.append(value)
            column += 1
        if column >= line:
            out += b'\r\n'
            column = 0
    crc = zlib.crc32(payload)
    return (f'=ybegin line={line} size={len(payload)} name={name}\r\n'.encode() + bytes(out)
            + f'\r\n=yend size={len(payload)} crc32={crc:08x}\r\n'.encode())


(message_dir / 'yenc_body_attachment.eml').write_bytes(
    headers('yEnc encoded attachment', 3, 'Newsgroups: alt.binaries.test\r\nContent-Type: text/plain; charset=us-ascii\r\n').encode()
    + b'\r\n' + yenc(bytes(range(256)) + data, 'all_bytes_and_lorem.bin'))

# SMTPUTF8 (RFC 6532): raw UTF-8 in headers and addresses, no encoded-words
(message_dir / 'smtputf8_raw_utf8_headers_and_addresses.eml').write_bytes(crlf(
    'From: Jørgen Ødegård <jørgen@bücher.example>\nTo: 張偉 <張偉@例え.テスト>\nCc: Ελένη <ελένη@παράδειγμα.δοκιμή>\n'
    'Subject: Grüße, 你好, привет 👋\nDate: ' + DATE + '\nMessage-ID: <variants-4@bücher.example>\nMIME-Version: 1.0\n'
    'Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\nBlåbærsyltetøy. 你好. Привет.\n').encode())

# Broken quoted-printable: invalid escapes, lowercase hex, trailing '=' at end, lines over 76 and 998 characters
qp = ('Valid soft break=\nand =C3=A6=C3=B8=C3=A5\n'
      'Invalid escape =ZZ and =4 and lone = sign\n'
      'Lowercase hex =c3=a6\n'
      'Line longer than 76: ' + 'x' * 120 + '\n'
      'Line longer than 998: ' + 'y' * 1100 + '\n'
      'Trailing equals at end of body=')
(message_dir / 'quoted_printable_broken_escapes_long_lines.eml').write_bytes(
    (headers('Broken quoted-printable', 5, 'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n')
     + '\r\n' + crlf(qp)).encode())

# mboxrd: ">From " escaping, with lines that need one and two levels of quoting
mboxrd = ''
for number, body in [(6, 'From here on the line starts with From.\n>From an already quoted line.\nEnd.\n'),
                     (7, 'Second message.\n')]:
    escaped = ''.join('>' + line if line.lstrip('>').startswith('From ') else line for line in body.splitlines(True))
    mboxrd += ('From jane.doe@example.com Mon Jun 24 12:00:00 2013\n'
               + headers(f'mboxrd message {number - 5}', number).replace('\r\n', '\n')
               + 'Content-Type: text/plain; charset=us-ascii\n\n' + escaped + '\n')
(mailbox_dir / 'inbox_mboxrd.mbox').write_text(mboxrd)

# Maildir: new/ (unread) and cur/ (read, flags after ":2,"); tmp/ is empty and therefore not in git
maildir = mailbox_dir / 'maildir'
shutil.rmtree(maildir, ignore_errors=True)
for state, name, subject, number in [('new', '1372075200.M1P100.test-files', 'Unread message', 8),
                                     ('cur', '1372075201.M2P100.test-files:2,S', 'Read message', 9),
                                     ('cur', '1372075202.M3P100.test-files:2,FRS', 'Flagged, replied, read', 10)]:
    (maildir / state).mkdir(parents=True, exist_ok=True)
    (maildir / state / name).write_text(headers(subject, number).replace('\r\n', '\n')
                                        + 'Content-Type: text/plain; charset=us-ascii\n\n' + lorem)
