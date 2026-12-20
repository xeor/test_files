#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# ///
# Parser differentials in message/parser_differential/, bytes by hand: two From headers, groups and comments in addresses,
# quoted local parts, no Date/Message-ID, lines over 998, bare LF/CR, NUL bytes, raw 8-bit headers, two boundary parameters
# (attachment visible under one of them), two Content-Type headers, RFC 2231 continuations next to a plain filename,
# message/partial (2 parts), message/external-body (URL and local-file).
# What Python's email package sees with compat32, default and strict (raise_on_defect) policies, and Node mailparser
# (simpleParser, pinned in node/package.json), in expected.json. Setup: npm --prefix email/_script/node ci
import email
import email.policy
import email.utils
import json
import subprocess
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'message' / 'parser_differential'
NODE = Path(__file__).resolve().parent / 'node'
MAILPARSER = 'Node mailparser ' + json.loads((NODE / 'package.json').read_text())['dependencies']['mailparser']
COMPARED = ('Subject', 'Content-Type', 'attachments')
DATE = 'Mon, 24 Jun 2013 12:00:00 +0000'
written = {}


def head(subject, number, extra=b'', date=True, message_id=True, sender=b'From: Jane Doe <jane.doe@example.com>\r\n'):
    return (sender + b'To: John Doe <john.doe@test-files.example>\r\n' + b'Subject: ' + subject.encode() + b'\r\n'
            + (f'Date: {DATE}\r\n'.encode() if date else b'') + (f'Message-ID: <differential-{number}@example.com>\r\n'.encode() if message_id else b'')
            + b'MIME-Version: 1.0\r\n' + extra)


def write(name, data, what):
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_bytes(data)
    written[name] = what


TEXT = b'Content-Type: text/plain; charset=utf-8\r\n'


def messages():
    write('two_from_headers.eml', head('Two From headers', 1, TEXT, sender=b'From: Trusted Sender <ceo@example.com>\r\nFrom: Attacker <attacker@example.invalid>\r\n')
          + b'\r\nWhich From does the client show, and which one did DMARC check?\r\n',
          'two From headers: ceo@example.com then attacker@example.invalid')
    write('address_group_and_comments.eml',
          b'From: (the sender) jane.doe(at work)@example.com (Jane)\r\nTo: undisclosed-recipients:;\r\n'
          b'Cc: Team: john.doe@test-files.example (John), "Doe, Jane" <jane.doe@example.com>;, other@example.com\r\n'
          + b'Subject: Groups and comments\r\nDate: ' + DATE.encode() + b'\r\nMessage-ID: <differential-2@example.com>\r\nMIME-Version: 1.0\r\n' + TEXT
          + b'\r\nEmpty group in To, named group in Cc, comments around and inside the From address.\r\n',
          'comments inside the From address, empty group in To, named group with a quoted comma in Cc')
    write('quoted_local_parts.eml',
          b'From: "attacker@example.invalid"@example.com\r\nTo: "john..doe"@test-files.example, "a\\"b c"@test-files.example\r\n'
          b'Reply-To: "user@example.com <attacker@example.invalid>"@example.invalid\r\n'
          + b'Subject: Quoted local parts\r\nDate: ' + DATE.encode() + b'\r\nMessage-ID: <differential-3@example.com>\r\nMIME-Version: 1.0\r\n' + TEXT
          + b'\r\nThe From domain is example.com; the local part looks like another address.\r\n',
          'quoted local parts containing @, double dots, escaped quote, and a whole address')
    write('missing_date_and_message_id.eml', head('No Date and no Message-ID', 4, TEXT, date=False, message_id=False) + b'\r\nRFC 5322 requires Date.\r\n',
          'no Date, no Message-ID')
    long_header = b'X-Long: ' + b'a' * 1500 + b'\r\n'
    write('lines_over_998.eml', head('Lines over 998 octets', 5, TEXT + long_header) + b'\r\n' + b'b' * 2000 + b'\r\nend\r\n',
          '1508-octet header line, 2000-octet body line (limit 998)')
    write('bare_lf_and_bare_cr.eml',
          b'From: Jane Doe <jane.doe@example.com>\nTo: John Doe <john.doe@test-files.example>\r\nSubject: Bare LF and bare CR\n'
          + b'Date: ' + DATE.encode() + b'\r\nMessage-ID: <differential-6@example.com>\rX-After-Bare-CR: yes\r\nMIME-Version: 1.0\r\n' + TEXT
          + b'\r\nline ending CRLF\r\nline ending LF\nline ending CR\rlast line\r\n',
          'From and Subject end in bare LF; Message-ID ends in bare CR followed by another header; mixed body line ends')
    write('nul_bytes.eml', head('NUL\x00 in the subject', 7, TEXT) + b'\r\nbefore NUL\x00after NUL\r\n', 'NUL in the Subject and in the body')
    write('eight_bit_headers_latin1.eml', head('placeholder', 8, b'Content-Type: text/plain; charset=iso-8859-1\r\n').replace(
          b'Subject: placeholder', 'Subject: Blåbærsyltetøy på 8-bit'.encode('latin-1')) + 'Rå æøå i ISO-8859-1.\r\n'.encode('latin-1').join([b'\r\n', b'']),
          'raw ISO-8859-1 bytes in Subject (no encoded-word), declared only in the body Content-Type')
    boundary_body = (b'--outer\r\n' + TEXT + b'\r\nVisible text. The boundary parameter appears twice.\r\n'
                     b'--inner\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename="hidden.txt"\r\n\r\n'
                     b'Attachment that only the parser using the second boundary parameter sees.\r\n--inner--\r\n--outer--\r\n')
    write('two_boundary_parameters.eml', head('Two boundary parameters', 9, b'Content-Type: multipart/mixed; boundary="outer"; boundary="inner"\r\n')
          + b'\r\n' + boundary_body,
          'boundary="outer" then boundary="inner": with outer, one text part (hidden.txt is text inside it); with inner, hidden.txt is an attachment')
    write('two_content_type_headers.eml',
          head('Two Content-Type headers', 10, b'Content-Type: text/plain; charset=utf-8\r\nContent-Type: text/html; charset=utf-8\r\n')
          + b'\r\n<p>Shown as <b>HTML</b> or as plain text, depending on which header wins.</p>\r\n',
          'Content-Type text/plain then text/html')
    write('rfc2231_continuations_and_plain_filename.eml',
          head('RFC 2231 file name continuations', 11, b'Content-Type: multipart/mixed; boundary="b11"\r\n') + b'\r\n--b11\r\n' + TEXT
          + b'\r\nSee attachment.\r\n--b11\r\nContent-Type: text/plain; charset=utf-8; name="invoice.txt"\r\n'
          b"Content-Disposition: attachment; filename=\"invoice.txt\";\r\n filename*0*=UTF-8''r%C3%A9sum%C3%A9_;\r\n filename*1=\"continued_\";\r\n filename*2=\"part.txt\"\r\n"
          b'\r\nAttachment with two different file names.\r\n--b11--\r\n',
          'filename="invoice.txt" and RFC 2231 filename*0*/1/2 = "résumé_continued_part.txt" on the same disposition')
    inner = head('Reassembled from message/partial', 12, TEXT) + b'\r\nFirst half of the body, ' + b'second half of the body.\r\n'
    half = len(inner) // 2
    for number, chunk in ((1, inner[:half]), (2, inner[half:])):
        write(f'message_partial_{number}_of_2.eml',
              head(f'message/partial {number} of 2', 120 + number, f'Content-Type: message/partial; id="test-files-partial-1@example.com"; number={number}; total=2\r\n'.encode())
              + b'\r\n' + chunk, f'message/partial number {number} of 2; joined they form one RFC 822 message')
    write('message_external_body.eml',
          head('message/external-body', 13, b'Content-Type: multipart/mixed; boundary="b13"\r\n') + b'\r\n--b13\r\n' + TEXT + b'\r\nTwo external bodies.\r\n'
          b'--b13\r\nContent-Type: message/external-body; access-type=URL; URL="https://example.invalid/report.pdf"\r\n\r\n'
          b'Content-Type: application/pdf\r\nContent-ID: <external-1@example.com>\r\n\r\n'
          b'--b13\r\nContent-Type: message/external-body; access-type=local-file; name="/etc/passwd"; site="example.invalid"\r\n\r\n'
          b'Content-Type: text/plain\r\nContent-ID: <external-2@example.com>\r\n\r\n--b13--\r\n',
          'message/external-body with access-type URL (example.invalid) and local-file /etc/passwd')


POLICIES = {'compat32': email.policy.compat32, 'default': email.policy.default,
            'strict': email.policy.default.clone(raise_on_defect=True)}


def view(data, policy):
    try:
        message = email.message_from_bytes(data, policy=policy)
        parts = list(message.walk())
    except (email.errors.MessageError, ValueError, IndexError) as error:
        return {'error': f'{type(error).__name__}: {error}'[:200]}
    defects = sorted({type(d).__name__ for part in parts for d in part.defects})
    froms = message.get_all('From') or []
    return {'From': [str(f)[:80] for f in froms], 'Subject': str(message.get('Subject'))[:80] if message.get('Subject') is not None else None,
            'Content-Type': message.get_content_type(), 'parts': [p.get_content_type() for p in parts],
            'attachments': [p.get_filename() for p in parts if p.get_filename()], 'defects': defects}


def address_view(data):
    message = email.message_from_bytes(data, policy=email.policy.compat32)
    fields = {}
    for name in ('From', 'To', 'Cc', 'Reply-To'):
        values = message.get_all(name)
        if values:
            fields[name] = {'getaddresses strict': email.utils.getaddresses(values), 'getaddresses strict=False': email.utils.getaddresses(values, strict=False)}
    return fields


def mailparser_views(names):
    if not (NODE / 'node_modules' / 'mailparser').is_dir():
        raise SystemExit(f'mailparser missing: npm --prefix {NODE} ci')
    result = subprocess.run(['mise', 'exec', 'node@26', '--', 'node', str(NODE / 'parse.mjs'), *(str(out / n) for n in names)],
                            check=True, capture_output=True)
    return json.loads(result.stdout)


if __name__ == '__main__':
    messages()
    node_views = mailparser_views(written)
    expected = {}
    for name, what in written.items():
        data = (out / name).read_bytes()
        views = {f'Python email {policy}': view(data, value) for policy, value in POLICIES.items()}
        views[MAILPARSER] = node_views[name]
        addresses = address_view(data)
        keys = sorted({k for v in views.values() for k in v})
        compared = {label: v for label, v in views.items() if label != MAILPARSER}
        differences = {k: {label: v.get(k) for label, v in compared.items()} for k in keys if len({json.dumps(v.get(k)) for v in compared.values()}) > 1}
        differences.update({f'{k} (Python default vs mailparser)': {'Python email default': views['Python email default'].get(k), MAILPARSER: views[MAILPARSER].get(k)}
                            for k in COMPARED if json.dumps(views['Python email default'].get(k)) != json.dumps(views[MAILPARSER].get(k))})
        differences.update({f'{field} getaddresses strict vs strict=False': pair for field, pair in addresses.items()
                            if pair['getaddresses strict'] != pair['getaddresses strict=False']})
        expected[name] = {'what': what, 'differences': differences, **views, 'addresses (compat32 headers)': addresses}
    (out / 'expected.json').write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')
    for name, entry in expected.items():
        print(name, json.dumps(entry['differences'], ensure_ascii=False)[:600])
