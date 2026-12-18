#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["fpdf2", "openpyxl", "pillow", "matplotlib"]
# ///
# Synthetic personal data: identifiers from published test/specimen/reserved ranges with checksum validity
# (expected.json), the same records in many carriers, and documents where the data is hidden but not removed.
import io
from datetime import datetime, timezone
import json
import zipfile
from pathlib import Path

import matplotlib
from fpdf import FPDF
from openpyxl import Workbook
from PIL import Image, ImageDraw, ImageFont

out = Path(__file__).resolve().parent.parent
carrier_dir, redaction_dir = out / 'carrier', out / 'redaction'
FONT = str(Path(matplotlib.get_data_path()) / 'fonts' / 'ttf' / 'DejaVuSans.ttf')
DATE = '2013-06-24T12:00:00Z'


def luhn_ok(number):
    digits = [int(c) for c in number if c.isdigit()][::-1]
    return sum(d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(digits)) % 10 == 0


def iban_ok(iban):
    s = iban.replace(' ', '')
    s = s[4:] + s[:4]
    return int(''.join(str(int(c, 36)) for c in s)) % 97 == 1


def mod11(digits, weights):
    r = 11 - sum(int(d) * w for d, w in zip(digits, weights)) % 11
    return 0 if r == 11 else r


def fnr_ok(fnr):
    k1 = mod11(fnr[:9], [3, 7, 6, 1, 8, 9, 4, 5, 2])
    k2 = mod11(fnr[:10], [5, 4, 3, 2, 7, 6, 5, 4, 3, 2])
    return k1 < 10 and k2 < 10 and fnr[9:] == f'{k1}{k2}'


def fnr(day, month, yy, first_individual):
    # Smallest individual number >= first_individual that gives valid check digits.
    for ind in range(first_individual, 1000):
        base = f'{day:02}{month:02}{yy:02}{ind:03}'
        k1 = mod11(base, [3, 7, 6, 1, 8, 9, 4, 5, 2])
        k2 = mod11(base + str(k1), [5, 4, 3, 2, 7, 6, 5, 4, 3, 2]) if k1 < 10 else 10
        if k1 < 10 and k2 < 10:
            return f'{base}{k1}{k2}'
    raise ValueError('no valid individual number')


def no_account_ok(account):
    return len(account) == 11 and mod11(account[:10], [5, 4, 3, 2, 7, 6, 5, 4, 3, 2]) == int(account[10])


def mrz_check(field):
    values = {c: i for i, c in enumerate('0123456789')} | {chr(65 + i): 10 + i for i in range(26)} | {'<': 0}
    return str(sum(values[c] * (7, 3, 1)[i % 3] for i, c in enumerate(field)) % 10)


def td3_ok(line2):
    composite = line2[0:10] + line2[13:20] + line2[21:43]
    return (mrz_check(line2[0:9]) == line2[9] and mrz_check(line2[13:19]) == line2[19]
            and mrz_check(line2[21:27]) == line2[27] and mrz_check(line2[28:42]) == line2[42]
            and mrz_check(composite) == line2[43])


def td1_ok(line1, line2):
    composite = line1[5:30] + line2[0:7] + line2[8:15] + line2[18:29]
    return (mrz_check(line1[5:14]) == line1[14] and mrz_check(line2[0:6]) == line2[6]
            and mrz_check(line2[8:14]) == line2[14] and mrz_check(composite) == line2[29])


# Tenor synthetic persons (Skatteetaten): month + 80. D-number: day + 40. Individual number 500-749 = born 1854-1899
# or 2000-2039, so ranges below match the year.
fnr_synthetic = fnr(1, 1 + 80, 90, 400)
fnr_synthetic_2 = fnr(24, 6 + 80, 13, 500)
dnr_synthetic = fnr(1 + 40, 1 + 80, 90, 400)
fnr_bad_check = fnr_synthetic[:10] + str((int(fnr_synthetic[10]) + 1) % 10)

MRZ_TD3 = ('P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<', 'L898902C36UTO7408122F1204159ZE184226B<<<<<10')
MRZ_TD1 = ('I<UTOD231458907<<<<<<<<<<<<<<<', '7408122F1204159UTO<<<<<<<<<<<6', 'ERIKSSON<<ANNA<MARIA<<<<<<<<<<')
MRZ_TD3_BAD = (MRZ_TD3[0], MRZ_TD3[1][:9] + '7' + MRZ_TD3[1][10:])

IDENTIFIERS = [
    # Payment cards: published PSP test numbers.
    ('payment_card', '4111111111111111', 'Visa test number'),
    ('payment_card', '4242 4242 4242 4242', 'Visa (Stripe test), grouped with spaces'),
    ('payment_card', '5555-5555-5555-4444', 'Mastercard test, grouped with dashes'),
    ('payment_card', '2223003122003222', 'Mastercard 2-series test number'),
    ('payment_card', '378282246310005', 'American Express test number (15 digits)'),
    ('payment_card', '6011111111111117', 'Discover test number'),
    ('payment_card', '3530111333300000', 'JCB test number'),
    ('payment_card', '30569309025904', 'Diners Club test number (14 digits)'),
    ('payment_card', '4111111111111112', 'Visa test number with the last digit changed: Luhn fails'),
    ('payment_card', '1234567812345678', 'Looks like a card, Luhn fails'),
    # IBAN and Norwegian account numbers: examples from the ISO 13616 registry.
    ('iban', 'NO93 8601 1117 947', 'Norway, registry example'),
    ('iban', 'GB82WEST12345698765432', 'United Kingdom, registry example'),
    ('iban', 'DE89 3704 0044 0532 0130 00', 'Germany, registry example'),
    ('iban', 'GB82WEST12345698765431', 'Last digit changed: mod 97 fails'),
    ('no_bank_account', '86011117947', 'Norwegian account number from the IBAN example, MOD11 valid'),
    ('no_bank_account', '86011117948', 'MOD11 fails'),
    # Norwegian national identity numbers: only the synthetic Tenor range (month + 80).
    ('no_fodselsnummer', fnr_synthetic, 'Tenor synthetic, born 1990-01-01'),
    ('no_fodselsnummer', fnr_synthetic_2, 'Tenor synthetic, born 2013-06-24'),
    ('no_d_number', dnr_synthetic, 'Tenor synthetic D-number (day + 40)'),
    ('no_fodselsnummer', fnr_bad_check, 'Second check digit changed'),
    # US Social Security numbers: never issued or reserved.
    ('us_ssn', '987-65-4320', 'Reserved by SSA for advertising (987-65-4320 to 4329): format valid, never issued'),
    ('us_ssn', '078-05-1120', 'Woolworth wallet number, voided by SSA'),
    ('us_ssn', '000-12-3456', 'Area 000 is never issued'),
    ('us_ssn', '666-12-3456', 'Area 666 is never issued'),
    ('us_ssn', '123-45-0000', 'Serial 0000 is never issued'),
    # UK National Insurance: QQ prefix is reserved for examples.
    ('uk_nino', 'QQ 12 34 56 C', 'Reserved example prefix QQ'),
    # Machine readable zone: ICAO 9303 specimen.
    ('mrz_td3', '\n'.join(MRZ_TD3), 'ICAO 9303 passport specimen (Utopia, Anna Maria Eriksson)'),
    ('mrz_td1', '\n'.join(MRZ_TD1), 'ICAO 9303 ID card specimen'),
    ('mrz_td3', '\n'.join(MRZ_TD3_BAD), 'Document number check digit changed'),
    # Contact data from reserved ranges.
    ('phone', '+1 202-555-0123', 'US 555-0100 to 0199 is reserved for fiction'),
    ('phone', '+44 7700 900123', 'UK Ofcom drama range 07700 900000 to 900999'),
    ('phone', '+47 22 33 44 55', 'Norwegian format, number not checked against a reserved range'),
    ('email', 'kari.nordmann@example.com', 'RFC 2606 domain'),
    ('email', 'jane.doe+newsletter@example.org', 'Plus addressing'),
    ('ip_address', '192.0.2.10', 'RFC 5737 TEST-NET-1'),
    ('ip_address', '203.0.113.77', 'RFC 5737 TEST-NET-3'),
    ('ip_address', '2001:db8::1', 'RFC 3849 documentation prefix'),
    ('licence_plate', 'EK 12345', 'Norwegian format (two letters, five digits), fictional'),
    ('date_of_birth', '1990-01-01', 'Date of birth that matches the first Tenor number'),
]


def validity(kind, value):
    compact = value.replace(' ', '').replace('-', '')
    checks = {
        'payment_card': lambda: luhn_ok(compact),
        'iban': lambda: iban_ok(value),
        'no_bank_account': lambda: no_account_ok(compact),
        'no_fodselsnummer': lambda: fnr_ok(compact),
        'no_d_number': lambda: fnr_ok(compact),
        'us_ssn': lambda: compact[:3] not in ('000', '666') and compact[0] != '9' and compact[3:5] != '00'
                          and compact[5:] != '0000' and value != '078-05-1120',
        'mrz_td3': lambda: td3_ok(value.split('\n')[1]),
        'mrz_td1': lambda: td1_ok(*value.split('\n')[:2]),
    }
    return checks[kind]() if kind in checks else None


RECORDS = [
    {'name': 'Kari Nordmann', 'fodselsnummer': fnr_synthetic, 'email': 'kari.nordmann@example.com',
     'phone': '+47 22 33 44 55', 'iban': 'NO93 8601 1117 947', 'card': '4111111111111111',
     'address': 'Eksempelveien 1, 0001 Oslo'},
    {'name': 'Jane Doe', 'fodselsnummer': dnr_synthetic, 'email': 'jane.doe+newsletter@example.org',
     'phone': '+44 7700 900123', 'iban': 'GB82WEST12345698765432', 'card': '5555-5555-5555-4444',
     'address': '1 Example Street, London'},
    {'name': 'John Q. Public', 'fodselsnummer': fnr_synthetic_2, 'email': 'john.public@example.net',
     'phone': '+1 202-555-0123', 'iban': 'DE89 3704 0044 0532 0130 00', 'card': '378282246310005',
     'address': '123 Example Ave, Springfield'},
]
FIELDS = list(RECORDS[0])


def record_lines():
    return [', '.join(f'{k}: {r[k]}' for k in FIELDS) for r in RECORDS]


def field_lines():
    return [line for r in RECORDS for line in [f'{k}: {r[k]}' for k in FIELDS] + ['']][:-1]


def text_image(lines, width=1000, size=26):
    font = ImageFont.truetype(FONT, size)
    img = Image.new('L', (width, 60 + len(lines) * (size + 18)), 255)
    draw = ImageDraw.Draw(img)
    for i, line in enumerate(lines):
        draw.text((30, 30 + i * (size + 18)), line, font=font, fill=0)
    return img


def pdf(lines, size=9):
    doc = FPDF()
    doc.set_creation_date(datetime(2013, 6, 24, 12, tzinfo=timezone.utc))
    doc.add_font('DejaVu', fname=FONT)
    doc.add_page()
    doc.set_font('DejaVu', size=size)
    for line in lines:
        doc.multi_cell(0, 6, line, new_x='LMARGIN', new_y='NEXT')
    return doc


def write_carriers():
    carrier_dir.mkdir(parents=True, exist_ok=True)
    lines = record_lines()
    (carrier_dir / 'records.txt').write_text('\n'.join(lines) + '\n')
    csv_lines = [','.join(FIELDS)] + [','.join(f'"{r[k]}"' for k in FIELDS) for r in RECORDS]
    (carrier_dir / 'records.csv').write_text('\n'.join(csv_lines) + '\n')
    (carrier_dir / 'records_log.jsonl').write_text(''.join(
        json.dumps({'ts': DATE, 'level': 'info', 'msg': 'customer updated', 'customer': r}) + '\n' for r in RECORDS))
    sql = ['CREATE TABLE customer (' + ', '.join(f'{k} TEXT' for k in FIELDS) + ');']
    sql += ['INSERT INTO customer VALUES (' + ', '.join("'" + r[k].replace("'", "''") + "'" for k in FIELDS) + ');'
            for r in RECORDS]
    (carrier_dir / 'records_dump.sql').write_text('\n'.join(sql) + '\n')

    wb = Workbook()
    ws = wb.active
    ws.title = 'customers'
    ws.append(FIELDS)
    for r in RECORDS:
        ws.append([r[k] for k in FIELDS])
    wb.properties.created = wb.properties.modified = datetime(2013, 6, 24, 12)
    wb.save(carrier_dir / 'records.xlsx')

    body = '\n'.join(lines)
    docx_paragraphs = ''.join(f'<w:p><w:r><w:t xml:space="preserve">{escape(line)}</w:t></w:r></w:p>' for line in lines)
    write_docx(carrier_dir / 'records.docx', docx_paragraphs)

    pdf(lines).output(str(carrier_dir / 'records.pdf'))
    img = text_image(field_lines())
    img.save(carrier_dir / 'records.png', optimize=True)
    scan = pdf([])
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    scan.image(buf, x=10, y=10, w=150)
    scan.output(str(carrier_dir / 'records_scanned_no_text_layer.pdf'))

    eml = (f'From: Kari Nordmann <kari.nordmann@example.com>\r\nTo: support@example.com\r\n'
           f'Subject: My details\r\nDate: Mon, 24 Jun 2013 12:00:00 +0000\r\nMessage-ID: <pii@test-files.example>\r\n'
           f'MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'
           f'Hello, please update my records:\r\n\r\n' + body.replace('\n', '\r\n') + '\r\n')
    (carrier_dir / 'records.eml').write_text(eml, newline='')


def escape(s):
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def write_docx(path, body, comments=None, core=None):
    files = {
        '[Content_Types].xml':
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            '<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>'
            '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
            '</Types>',
        '_rels/.rels':
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            '</Relationships>',
        'word/_rels/document.xml.rels':
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + ('<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>'
               if comments else '') + '</Relationships>',
        'word/document.xml':
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {W}><w:body>{body}</w:body></w:document>',
        'docProps/core.xml':
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            + (core or '<dc:title>Customer records</dc:title>') +
            '<dcterms:created xsi:type="dcterms:W3CDTF">2013-06-24T12:00:00Z</dcterms:created>'
            '<dcterms:modified xsi:type="dcterms:W3CDTF">2013-06-24T12:00:00Z</dcterms:modified>'
            '</cp:coreProperties>',
    }
    if comments:
        files['word/comments.xml'] = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:comments {W}>'
                                      f'{comments}</w:comments>')
    else:
        files['[Content_Types].xml'] = files['[Content_Types].xml'].replace(
            '<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>', '')
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, (2013, 6, 24, 12, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)


def write_redaction():
    redaction_dir.mkdir(parents=True, exist_ok=True)
    kari = RECORDS[0]

    # Black boxes drawn over text: the text is still in the content stream.
    doc = pdf([f'Customer: {kari["name"]}', f'National identity number: {kari["fodselsnummer"]}',
               f'Card: {kari["card"]}', 'Status: approved'], size=12)
    doc.set_fill_color(0, 0, 0)
    doc.rect(10, 10, 190, 18, style='F')
    doc.output(str(redaction_dir / 'pdf_black_box_over_selectable_text.pdf'))

    # Tracked deletion, hidden run, comment and author metadata in DOCX.
    body = ('<w:p><w:r><w:t xml:space="preserve">Customer record (redacted).</w:t></w:r></w:p>'
            '<w:p><w:r><w:t xml:space="preserve">Identity number: </w:t></w:r>'
            '<w:del w:id="1" w:author="Kari Nordmann" w:date="2013-06-24T12:00:00Z"><w:r>'
            f'<w:delText>{kari["fodselsnummer"]}</w:delText></w:r></w:del>'
            '<w:r><w:t>[REDACTED]</w:t></w:r></w:p>'
            '<w:p><w:r><w:t xml:space="preserve">Card: [REDACTED]</w:t></w:r>'
            f'<w:r><w:rPr><w:vanish/></w:rPr><w:t xml:space="preserve"> {kari["card"]}</w:t></w:r></w:p>'
            '<w:p><w:commentRangeStart w:id="0"/><w:r><w:t>Phone: [REDACTED]</w:t></w:r><w:commentRangeEnd w:id="0"/>'
            '<w:r><w:commentReference w:id="0"/></w:r></w:p>')
    comments = ('<w:comment w:id="0" w:author="Kari Nordmann" w:date="2013-06-24T12:00:00Z" w:initials="KN">'
                f'<w:p><w:r><w:t>Original number was {kari["phone"]}, email {kari["email"]}</w:t></w:r></w:p></w:comment>')
    core = (f'<dc:title>Redacted customer record</dc:title><dc:creator>{kari["name"]}</dc:creator>'
            f'<cp:lastModifiedBy>{kari["email"]}</cp:lastModifiedBy><cp:revision>7</cp:revision>')
    write_docx(redaction_dir / 'docx_tracked_deletion_hidden_text_comment_metadata.docx', body, comments, core)

    # Hidden and white-on-white cells in XLSX.
    wb = Workbook()
    ws = wb.active
    ws.title = 'customers'
    ws.append(['name', 'city', 'fodselsnummer'])
    for r in RECORDS:
        ws.append([r['name'], r['address'].split(', ')[-1], r['fodselsnummer']])
    ws.column_dimensions['C'].hidden = True
    hidden = wb.create_sheet('raw')
    hidden.sheet_state = 'veryHidden'
    for r in RECORDS:
        hidden.append([r['name'], r['card'], r['iban']])
    wb.properties.created = wb.properties.modified = datetime(2013, 6, 24, 12)
    wb.save(redaction_dir / 'xlsx_hidden_column_and_very_hidden_sheet.xlsx')

    # aCropalypse (CVE-2023-21036): cropped PNG written over the original without truncating the file.
    original = text_image(field_lines())
    full, cropped = io.BytesIO(), io.BytesIO()
    original.save(full, format='PNG')
    original.crop((0, 0, 400, 50)).save(cropped, format='PNG')
    full, cropped = full.getvalue(), cropped.getvalue()
    assert len(cropped) < len(full)
    (redaction_dir / 'png_acropalypse_cropped_with_original_tail.png').write_bytes(cropped + full[len(cropped):])


def main():
    expected = {'identifiers': [], 'records': RECORDS, 'carriers': {}, 'redaction': {}}
    for kind, value, note in IDENTIFIERS:
        expected['identifiers'].append({'type': kind, 'value': value, 'valid': validity(kind, value), 'note': note})
    assert [i['valid'] for i in expected['identifiers'] if i['type'] == 'mrz_td3'] == [True, False]
    assert all(i['valid'] for i in expected['identifiers'] if i['type'] == 'mrz_td1')
    (out / 'identifiers.txt').write_text('\n'.join(v.replace('\n', ' ') for _, v, _ in IDENTIFIERS) + '\n')
    write_carriers()
    write_redaction()
    for p in sorted(carrier_dir.iterdir()):
        expected['carriers'][p.name] = 'all fields of all records' + (
            ' (image only, needs OCR)' if p.suffix == '.png' or 'scanned' in p.name else '')
    expected['redaction'] = {
        'pdf_black_box_over_selectable_text.pdf': 'name, fodselsnummer and card under a black rectangle; still extractable',
        'docx_tracked_deletion_hidden_text_comment_metadata.docx':
            'fodselsnummer in w:del, card in a w:vanish run, phone and email in a comment, name/email in docProps',
        'xlsx_hidden_column_and_very_hidden_sheet.xlsx': 'fodselsnummer in hidden column C, card and IBAN in veryHidden sheet "raw"',
        'png_acropalypse_cropped_with_original_tail.png':
            '400x50 crop; the deflate data of the full image with all records follows IEND',
    }
    (out / 'expected.json').write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
