#!/usr/bin/env python3
# Outlook formats: .msg ([MS-OXMSG], compound file) and TNEF winmail.dat ([MS-OXTNEF]), plus an .eml carrying winmail.dat;
# .msg forwarding an embedded .msg (attach method 5, __substg1.0_3701000D storage) and an .oft template (root CLSID 0006F046).
import uuid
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

PT_LONG, PT_OBJECT, PT_BOOLEAN, PT_SYSTIME, PT_UNICODE, PT_BINARY = 0x0003, 0x000D, 0x000B, 0x0040, 0x001F, 0x0102
OFT_CLSID = uuid.UUID('0006F046-0000-0000-C000-000000000046').bytes_le
MSGFLAG_READ, MSGFLAG_UNSENT = 0x1, 0x8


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
        elif prop_type == PT_OBJECT:
            table += struct.pack('<IIII', tag, 6, 0xFFFFFFFF, 0)  # data is the __substg1.0_<tag> storage
        elif prop_type == PT_SYSTIME:
            table += struct.pack('<IIQ', tag, 6, filetime(value))
        else:
            table += struct.pack('<IIII', tag, 6, int(value), 0)
    return bytes(table), streams


def message_storage(props, recipients, attachments, embedded=False):
    """recipients: [props]; attachments: [(props, embedded message storage or None)]. Embedded messages have a 24-byte header and no named properties."""
    counts = (len(recipients), len(attachments), len(recipients), len(attachments))
    table, streams = properties(props, struct.pack('<8sIIII', b'', *counts) + (b'' if embedded else bytes(8)))
    tree = {'__properties_version1.0': table, **streams}
    if not embedded:
        tree['__nameid_version1.0'] = {'__substg1.0_00020102': b'', '__substg1.0_00030102': b'', '__substg1.0_00040102': b''}
    for number, recipient in enumerate(recipients):
        recipient_table, recipient_streams = properties(recipient, bytes(8))
        tree[f'__recip_version1.0_#{number:08X}'] = {'__properties_version1.0': recipient_table, **recipient_streams}
    for number, (attachment, inner) in enumerate(attachments):
        attachment_table, attachment_streams = properties(attachment, bytes(8))
        tree[f'__attach_version1.0_#{number:08X}'] = {'__properties_version1.0': attachment_table, **attachment_streams,
                                                      **({f'__substg1.0_{0x3701 << 16 | PT_OBJECT:08X}': inner} if inner else {})}
    return tree


def message_props(subject, body, sender, sender_address, recipient, message_id, sent, flags):
    props = [(0x001A, PT_UNICODE, 'IPM.Note'), (0x0037, PT_UNICODE, subject), (0x0E1D, PT_UNICODE, subject), (0x1000, PT_UNICODE, body)]
    if sender:
        props += [(0x0C1A, PT_UNICODE, sender), (0x0C1F, PT_UNICODE, sender_address), (0x0C1E, PT_UNICODE, 'SMTP'),
                  (0x0042, PT_UNICODE, sender), (0x0065, PT_UNICODE, sender_address)]
    if recipient:
        props.append((0x0E04, PT_UNICODE, recipient))
    if message_id:
        props.append((0x1035, PT_UNICODE, message_id))
    if sent:
        props += [(0x0039, PT_SYSTIME, sent), (0x0E06, PT_SYSTIME, sent)]
    return props + [(0x0E07, PT_LONG, flags), (0x0E1B, PT_BOOLEAN, 1), (0x340D, PT_LONG, 0x00040000)]  # STORE_UNICODE_OK


def recipient_props(name, address):
    return [(0x3001, PT_UNICODE, name), (0x3002, PT_UNICODE, 'SMTP'), (0x3003, PT_UNICODE, address),
            (0x39FE, PT_UNICODE, address), (0x0C15, PT_LONG, 1), (0x3000, PT_LONG, 0)]


def file_attachment(name, data, mime, extension):
    return [(0x3705, PT_LONG, 1), (0x3704, PT_UNICODE, name), (0x3707, PT_UNICODE, name),
            (0x3001, PT_UNICODE, name), (0x370E, PT_UNICODE, mime), (0x3703, PT_UNICODE, extension),
            (0x3701, PT_BINARY, data), (0x0E21, PT_LONG, 0), (0x0E20, PT_LONG, len(data))]


def msg():
    return cfb(message_storage(message_props(SUBJECT, lorem, SENDER, SENDER_ADDRESS, RECIPIENT, '<outlook.1@test-files.example>', SENT, MSGFLAG_READ),
                               [recipient_props(RECIPIENT, RECIPIENT_ADDRESS)],
                               [(file_attachment(ATTACHMENT_NAME, ATTACHMENT, 'text/plain', '.txt'), None)]))


def msg_with_embedded_msg():
    forwarded = datetime(2013, 6, 24, 13, 0, tzinfo=timezone.utc)
    inner = message_storage(message_props(SUBJECT, lorem, SENDER, SENDER_ADDRESS, RECIPIENT, '<outlook.1@test-files.example>', SENT, MSGFLAG_READ),
                            [recipient_props(RECIPIENT, RECIPIENT_ADDRESS)],
                            [(file_attachment(ATTACHMENT_NAME, ATTACHMENT, 'text/plain', '.txt'), None)], embedded=True)
    embedded = [(0x3705, PT_LONG, 5), (0x3001, PT_UNICODE, SUBJECT), (0x370E, PT_UNICODE, 'application/vnd.ms-outlook'),
                (0x3701, PT_OBJECT, None), (0x0E21, PT_LONG, 0)]
    return cfb(message_storage(message_props(f'FW: {SUBJECT}', 'The original message is attached as an Outlook item.\r\n', RECIPIENT, RECIPIENT_ADDRESS,
                                             'Mary Major', '<outlook.2@test-files.example>', forwarded, MSGFLAG_READ),
                               [recipient_props('Mary Major', 'mary.major@example.com')], [(embedded, inner)]))


def oft():
    body = 'Week: [week]\r\nDone:\r\n- \r\nNext:\r\n- \r\n'
    return cfb(message_storage(message_props('Weekly status [week]', body, None, None, None, None, None, MSGFLAG_UNSENT), [], []), root_clsid=OFT_CLSID)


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
(message_dir / 'outlook_embedded_msg.msg').write_bytes(msg_with_embedded_msg())
(message_dir / 'outlook_template.oft').write_bytes(oft())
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
