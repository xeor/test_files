#!/usr/bin/env python3
# Outlook formats: .msg ([MS-OXMSG], compound file) and TNEF winmail.dat ([MS-OXTNEF]), plus an .eml carrying winmail.dat.
import struct
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import format_datetime
from pathlib import Path

root = Path(__file__).resolve().parent.parent
repo = root.parent
sys.path.insert(0, str(repo / '_script'))
from cfb import cfb  # noqa: E402

message_dir = root / 'message'
lorem = (repo / 'archive_compressed' / '_sourcefiles' / 'lorem1.txt').read_text()
SENT = datetime(2013, 6, 24, 12, 0, tzinfo=timezone.utc)
SUBJECT = 'Outlook message with attachment'
SENDER, SENDER_ADDRESS = 'Jane Doe', 'jane.doe@example.com'
RECIPIENT, RECIPIENT_ADDRESS = 'John Doe', 'john.doe@test-files.example'
ATTACHMENT_NAME, ATTACHMENT = 'lorem.txt', lorem.encode()

PT_LONG, PT_BOOLEAN, PT_SYSTIME, PT_UNICODE, PT_BINARY = 0x0003, 0x000B, 0x0040, 0x001F, 0x0102


def filetime(moment):
    return int((moment - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


def properties(props, header):
    """props: [(prop_id, type, value)] -> (__properties_version1.0 bytes, {stream name: bytes})."""
    table, streams = bytearray(header), {}
    for prop_id, prop_type, value in props:
        tag = prop_id << 16 | prop_type
        if prop_type in (PT_UNICODE, PT_BINARY):
            data = value.encode('utf-16-le') if prop_type == PT_UNICODE else value
            streams[f'__substg1.0_{tag:08X}'] = data
            size = len(data) + (2 if prop_type == PT_UNICODE else 0)
            table += struct.pack('<IIII', tag, 6, size, 0)
        elif prop_type == PT_SYSTIME:
            table += struct.pack('<IIQ', tag, 6, filetime(value))
        else:
            table += struct.pack('<IIII', tag, 6, int(value), 0)
    return bytes(table), streams


def msg():
    top = [
        (0x001A, PT_UNICODE, 'IPM.Note'), (0x0037, PT_UNICODE, SUBJECT), (0x0E1D, PT_UNICODE, SUBJECT),
        (0x1000, PT_UNICODE, lorem), (0x0C1A, PT_UNICODE, SENDER), (0x0C1F, PT_UNICODE, SENDER_ADDRESS),
        (0x0C1E, PT_UNICODE, 'SMTP'), (0x0042, PT_UNICODE, SENDER), (0x0065, PT_UNICODE, SENDER_ADDRESS),
        (0x0E04, PT_UNICODE, RECIPIENT), (0x1035, PT_UNICODE, '<outlook.1@test-files.example>'),
        (0x0039, PT_SYSTIME, SENT), (0x0E06, PT_SYSTIME, SENT), (0x0E07, PT_LONG, 1), (0x0E1B, PT_BOOLEAN, 1),
        (0x340D, PT_LONG, 0x00040000),  # STORE_UNICODE_OK
    ]
    table, streams = properties(top, struct.pack('<8sIIII8s', b'', 1, 1, 1, 1, b''))
    recipient_table, recipient_streams = properties([
        (0x3001, PT_UNICODE, RECIPIENT), (0x3002, PT_UNICODE, 'SMTP'), (0x3003, PT_UNICODE, RECIPIENT_ADDRESS),
        (0x39FE, PT_UNICODE, RECIPIENT_ADDRESS), (0x0C15, PT_LONG, 1), (0x3000, PT_LONG, 0),
    ], b'\0' * 8)
    attachment_table, attachment_streams = properties([
        (0x3705, PT_LONG, 1), (0x3704, PT_UNICODE, ATTACHMENT_NAME), (0x3707, PT_UNICODE, ATTACHMENT_NAME),
        (0x3001, PT_UNICODE, ATTACHMENT_NAME), (0x370E, PT_UNICODE, 'text/plain'), (0x3703, PT_UNICODE, '.txt'),
        (0x3701, PT_BINARY, ATTACHMENT), (0x0E21, PT_LONG, 0), (0x0E20, PT_LONG, len(ATTACHMENT)),
    ], b'\0' * 8)
    tree = {
        '__properties_version1.0': table, **streams,
        '__nameid_version1.0': {'__substg1.0_00020102': b'', '__substg1.0_00030102': b'', '__substg1.0_00040102': b''},
        '__recip_version1.0_#00000000': {'__properties_version1.0': recipient_table, **recipient_streams},
        '__attach_version1.0_#00000000': {'__properties_version1.0': attachment_table, **attachment_streams},
    }
    return cfb(tree)


def tnef_attribute(level, attr_id, attr_type, data):
    return struct.pack('<BI I', level, attr_type << 16 | attr_id, len(data)) + data + struct.pack('<H', sum(data) & 0xFFFF)


def tnef_date(moment):
    return struct.pack('<7H', moment.year, moment.month, moment.day, moment.hour, moment.minute, moment.second, moment.isoweekday() % 7)


def tnef():
    # [MS-OXTNEF]: types atpString=1, atpText=2, atpDate=3, atpShort=4, atpLong=5, atpByte=6, atpDword=8
    MESSAGE, ATTACHMENT_LEVEL = 1, 2
    out = struct.pack('<IH', 0x223E9F78, 0x0001)
    out += tnef_attribute(MESSAGE, 0x9006, 8, struct.pack('<I', 0x00010000))  # attTnefVersion
    out += tnef_attribute(MESSAGE, 0x9007, 6, struct.pack('<II', 1252, 0))  # attOemCodepage
    out += tnef_attribute(MESSAGE, 0x8008, 7, b'IPM.Microsoft Mail.Note\0')  # attMessageClass
    out += tnef_attribute(MESSAGE, 0x8004, 1, SUBJECT.encode('cp1252') + b'\0')  # attSubject
    out += tnef_attribute(MESSAGE, 0x8005, 3, tnef_date(SENT))  # attDateSent
    out += tnef_attribute(MESSAGE, 0x800C, 2, lorem.encode('cp1252') + b'\0')  # attBody
    out += tnef_attribute(ATTACHMENT_LEVEL, 0x9002, 6, struct.pack('<HIHHI', 1, 0xFFFFFFFF, 0, 0, 0))  # attAttachRenddata
    out += tnef_attribute(ATTACHMENT_LEVEL, 0x8010, 1, ATTACHMENT_NAME.encode() + b'\0')  # attAttachTitle
    out += tnef_attribute(ATTACHMENT_LEVEL, 0x800F, 6, ATTACHMENT)  # attAttachData
    return out


(message_dir / 'outlook_attachment.msg').write_bytes(msg())
winmail = tnef()
(message_dir / 'winmail.dat').write_bytes(winmail)

mail = EmailMessage()
mail['From'] = f'{SENDER} <{SENDER_ADDRESS}>'
mail['To'] = f'{RECIPIENT} <{RECIPIENT_ADDRESS}>'
mail['Subject'] = 'Rich text message from Outlook (TNEF winmail.dat)'
mail['Date'] = format_datetime(SENT)
mail['Message-ID'] = '<tnef.1@test-files.example>'
mail.set_content('The attachment lorem.txt is inside winmail.dat.\n')
mail.add_attachment(winmail, maintype='application', subtype='ms-tnef', filename='winmail.dat')
(message_dir / 'tnef_winmail_dat_attachment.eml').write_bytes(mail.as_bytes(policy=SMTP))
