#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["parsedmarc==11.3.0", "sievelib==1.7.0"]
# ///
# Mail reports and policy in report/ for test-files.example, period 2026-12-18 UTC: DMARC aggregate (XML, .xml.gz, .zip, and
# the zip as it arrives by mail), DMARC failure report (RFC 6591), ARF abuse report (RFC 5965), TLS-RPT (RFC 8460: JSON,
# .json.gz, mail), DNS TXT records (SPF, DMARC, MTA-STS, TLS-RPT, BIMI; the MTA-STS policy is web/site/.well-known/mta-sts.txt),
# BIMI logo as SVG Tiny PS and a non-compliant one, Sieve script (valid, broken), Postfix log.
# Senders: 192.0.2.10 the real MTA, 198.51.100.25 a forwarder (SPF fails, DKIM passes), 203.0.113.66 the attacker.
# parsedmarc (offline) and sievelib results in expected.json.
import base64
import gzip
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import parsedmarc
import sievelib.parser

out = Path(__file__).resolve().parent.parent / 'report'
BEGIN = int(datetime(2026, 12, 18, tzinfo=UTC).timestamp())
END = BEGIN + 86399
DATE = 'Sat, 19 Dec 2026 06:00:00 +0000'
ZIP_TIME = (2026, 12, 19, 6, 0, 0)
RECEIVER = 'example.org'
DOMAIN = 'test-files.example'
written = {}


def write(name, data, what):
    (out / name).write_bytes(data if isinstance(data, bytes) else data.encode())
    written[name] = what


def crlf(text):
    return text.replace('\r\n', '\n').replace('\n', '\r\n').encode()


def record(ip, count, disposition, dkim, spf, header_from=DOMAIN, envelope_from=DOMAIN, reason='', dkim_domain=DOMAIN):
    policy_reason = f'\n        <reason>\n          <type>{reason}</type>\n        </reason>' if reason else ''
    return f'''  <record>
    <row>
      <source_ip>{ip}</source_ip>
      <count>{count}</count>
      <policy_evaluated>
        <disposition>{disposition}</disposition>
        <dkim>{dkim}</dkim>
        <spf>{spf}</spf>{policy_reason}
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>{header_from}</header_from>
      <envelope_from>{envelope_from}</envelope_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>{dkim_domain}</domain>
        <selector>test</selector>
        <result>{'pass' if dkim == 'pass' else 'fail'}</result>
      </dkim>
      <spf>
        <domain>{envelope_from}</domain>
        <scope>mfrom</scope>
        <result>{'pass' if spf == 'pass' else 'fail'}</result>
      </spf>
    </auth_results>
  </record>
'''


def dmarc_aggregate():
    xml = f'''<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <version>1.0</version>
  <report_metadata>
    <org_name>{RECEIVER}</org_name>
    <email>dmarc-reports@{RECEIVER}</email>
    <report_id>test-files-{BEGIN}</report_id>
    <date_range>
      <begin>{BEGIN}</begin>
      <end>{END}</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>{DOMAIN}</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>reject</p>
    <sp>reject</sp>
    <pct>100</pct>
    <fo>1</fo>
  </policy_published>
''' + record('192.0.2.10', 120, 'none', 'pass', 'pass') \
        + record('198.51.100.25', 7, 'none', 'pass', 'fail', envelope_from='lists.example.net', reason='forwarded') \
        + record('203.0.113.66', 42, 'reject', 'fail', 'fail', envelope_from='example.invalid', dkim_domain='example.invalid') + '</feedback>\n'
    stem = f'{RECEIVER}!{DOMAIN}!{BEGIN}!{END}'
    write('dmarc_aggregate.xml', xml, 'RFC 7489 aggregate: 120 aligned pass, 7 forwarded (SPF fail, DKIM pass), 42 from 203.0.113.66 rejected')
    write(f'{stem}.xml.gz', gzip.compress(xml.encode(), mtime=0), 'the aggregate report gzip-compressed, receiver!domain!begin!end name')
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(zipfile.ZipInfo(f'{stem}.xml', ZIP_TIME), xml)
    write(f'{stem}.zip', buffer.getvalue(), 'the aggregate report zipped')
    attachment = base64.encodebytes(buffer.getvalue()).decode()
    write('dmarc_aggregate_report.eml', crlf(f'''From: DMARC Reports <dmarc-reports@{RECEIVER}>
To: dmarc@{DOMAIN}
Subject: Report Domain: {DOMAIN} Submitter: {RECEIVER} Report-ID: <test-files-{BEGIN}>
Date: {DATE}
Message-ID: <dmarc-aggregate-{BEGIN}@{RECEIVER}>
MIME-Version: 1.0
Content-Type: application/zip; name="{stem}.zip"
Content-Disposition: attachment; filename="{stem}.zip"
Content-Transfer-Encoding: base64

{attachment}'''), 'aggregate report as delivered to the rua address: application/zip body')


ATTACK = f'''From: "{DOMAIN} IT" <it@{DOMAIN}>
To: john.doe@{RECEIVER}
Subject: Password expires today
Date: Fri, 18 Dec 2026 09:14:00 +0000
Message-ID: <attack-1@example.invalid>
Authentication-Results: mx.{RECEIVER}; dkim=fail header.d=example.invalid; spf=fail smtp.mailfrom=example.invalid; dmarc=fail (p=reject) header.from={DOMAIN}
Received: from attacker.example.invalid (attacker.example.invalid [203.0.113.66]) by mx.{RECEIVER}; Fri, 18 Dec 2026 09:14:00 +0000
'''


def failure_and_abuse_reports():
    write('dmarc_failure_report.eml', crlf(f'''From: DMARC Failure Reports <dmarc-failures@{RECEIVER}>
To: dmarc-forensic@{DOMAIN}
Subject: FW: Password expires today
Date: {DATE}
Message-ID: <dmarc-failure-1@{RECEIVER}>
MIME-Version: 1.0
Content-Type: multipart/report; report-type=feedback-report; boundary="ruf"

--ruf
Content-Type: text/plain; charset=us-ascii

This is an authentication failure report for an email message received from IP 203.0.113.66 on Fri, 18 Dec 2026 09:14:00 +0000.

--ruf
Content-Type: message/feedback-report

Feedback-Type: auth-failure
User-Agent: test-files/1.0
Version: 1
Original-Mail-From: <bounce@example.invalid>
Original-Rcpt-To: <john.doe@{RECEIVER}>
Arrival-Date: Fri, 18 Dec 2026 09:14:00 +0000
Source-IP: 203.0.113.66
Reported-Domain: {DOMAIN}
Authentication-Results: mx.{RECEIVER}; dmarc=fail (p=reject) header.from={DOMAIN}
Auth-Failure: dmarc
Delivery-Result: reject

--ruf
Content-Type: text/rfc822-headers

{ATTACK}
--ruf--
'''), 'RFC 6591 DMARC failure report (auth-failure, dmarc) with the attack headers')
    write('arf_abuse_report.eml', crlf(f'''From: Abuse Desk <abuse@{RECEIVER}>
To: abuse@{DOMAIN}
Subject: FW: Password expires today
Date: {DATE}
Message-ID: <arf-1@{RECEIVER}>
MIME-Version: 1.0
Content-Type: multipart/report; report-type=feedback-report; boundary="arf"

--arf
Content-Type: text/plain; charset=us-ascii

A user marked this message as spam/phishing.

--arf
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: test-files/1.0
Version: 1
Original-Mail-From: <bounce@example.invalid>
Original-Rcpt-To: <john.doe@{RECEIVER}>
Arrival-Date: Fri, 18 Dec 2026 09:14:00 +0000
Source-IP: 203.0.113.66
Reported-Domain: example.invalid
Reported-URI: https://example.invalid/login

--arf
Content-Type: message/rfc822
Content-Disposition: inline

{ATTACK}MIME-Version: 1.0
Content-Type: text/plain; charset=us-ascii

Your password expires today. Keep it at https://example.invalid/login

--arf--
'''), 'RFC 5965 ARF abuse report with the whole message (phishing link to example.invalid)')


def tls_rpt():
    report = {
        'organization-name': RECEIVER, 'date-range': {'start-datetime': '2026-12-18T00:00:00Z', 'end-datetime': '2026-12-18T23:59:59Z'},
        'contact-info': f'tlsrpt@{RECEIVER}', 'report-id': f'test-files-{BEGIN}@{RECEIVER}',
        'policies': [
            {'policy': {'policy-type': 'sts', 'policy-string': ['version: STSv1', 'mode: enforce', f'mx: mail.{DOMAIN}', f'mx: *.mx.{DOMAIN}', 'max_age: 604800'],
                        'policy-domain': DOMAIN, 'mx-host': [f'mail.{DOMAIN}', f'*.mx.{DOMAIN}']},
             'summary': {'total-successful-session-count': 120, 'total-failure-session-count': 3},
             'failure-details': [
                 {'result-type': 'certificate-expired', 'sending-mta-ip': '192.0.2.200', 'receiving-mx-hostname': f'backup.mx.{DOMAIN}',
                  'receiving-ip': '192.0.2.25', 'failed-session-count': 2},
                 {'result-type': 'certificate-host-mismatch', 'sending-mta-ip': '192.0.2.200', 'receiving-mx-hostname': f'old.{DOMAIN}',
                  'receiving-ip': '192.0.2.26', 'failed-session-count': 1, 'additional-information': f'https://{RECEIVER}/tlsrpt-help'}]},
            {'policy': {'policy-type': 'no-policy-found', 'policy-domain': f'lists.{DOMAIN}'},
             'summary': {'total-successful-session-count': 9, 'total-failure-session-count': 1},
             'failure-details': [{'result-type': 'starttls-not-supported', 'sending-mta-ip': '192.0.2.200',
                                  'receiving-mx-hostname': f'mx.lists.{DOMAIN}', 'failed-session-count': 1}]}]}
    data = json.dumps(report, indent=2) + '\n'
    write('tls_rpt.json', data, 'RFC 8460 report: STS policy with expired-certificate and host-mismatch failures, a domain without policy')
    write('tls_rpt.json.gz', gzip.compress(data.encode(), mtime=0), 'the TLS-RPT report gzip-compressed')
    write('tls_rpt_report.eml', crlf(f'''From: TLS Reports <tlsrpt@{RECEIVER}>
To: tlsrpt@{DOMAIN}
Subject: Report Domain: {DOMAIN} Submitter: {RECEIVER} Report-ID: <test-files-{BEGIN}@{RECEIVER}>
Date: {DATE}
Message-ID: <tlsrpt-{BEGIN}@{RECEIVER}>
TLS-Report-Domain: {DOMAIN}
TLS-Report-Submitter: {RECEIVER}
MIME-Version: 1.0
Content-Type: multipart/report; report-type=tlsrpt; boundary="tlsrpt"

--tlsrpt
Content-Type: text/plain; charset=us-ascii

This is an aggregate TLS report from {RECEIVER}.

--tlsrpt
Content-Type: application/tlsrpt+gzip
Content-Disposition: attachment; filename="{RECEIVER}!{DOMAIN}!{BEGIN}!{END}.json.gz"
Content-Transfer-Encoding: base64

{base64.encodebytes(gzip.compress(data.encode(), mtime=0)).decode()}
--tlsrpt--
'''), 'TLS-RPT as delivered: multipart/report; report-type=tlsrpt with application/tlsrpt+gzip')


def policy():
    write('dns_records.txt', f'''; zone {DOMAIN}; DKIM selector "test" is in message/dkim_dns_record.txt
{DOMAIN}.                 TXT "v=spf1 ip4:192.0.2.10 -all"
_dmarc.{DOMAIN}.          TXT "v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r; fo=1; rua=mailto:dmarc@{DOMAIN}; ruf=mailto:dmarc-forensic@{DOMAIN}"
_mta-sts.{DOMAIN}.        TXT "v=STSv1; id=20261219T000000"
_smtp._tls.{DOMAIN}.      TXT "v=TLSRPTv1; rua=mailto:tlsrpt@{DOMAIN},https://tlsrpt.{DOMAIN}/report"
default._bimi.{DOMAIN}.   TXT "v=BIMI1; l=https://{DOMAIN}/bimi_logo_tiny_ps.svg; a=https://{DOMAIN}/bimi_vmc.pem"
mta-sts.{DOMAIN}.         A   192.0.2.10
mail.{DOMAIN}.            A   192.0.2.10
{DOMAIN}.                 MX  10 mail.{DOMAIN}.
''', 'SPF, DMARC (rua, ruf), MTA-STS id, TLS-RPT, BIMI (l=, a= VMC URL, no VMC included)')
    write('bimi_logo_tiny_ps.svg', '''<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 64 64">
  <title>Test Files</title>
  <rect width="64" height="64" fill="#1e5aa8"/>
  <path d="M12 14h40v8H36v28h-8V22H12z" fill="#ffffff"/>
</svg>
''', 'SVG Tiny PS: version 1.2, baseProfile tiny-ps, title, square viewBox, no x/y, scripts or external references')
    write('bimi_logo_not_tiny_ps.svg', '''<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" version="1.1" x="0" y="0" width="64" height="48" viewBox="0 0 64 48">
  <rect width="64" height="48" fill="#1e5aa8"/>
  <image xlink:href="https://example.invalid/logo.png" width="64" height="48"/>
  <script>console.log("script in a BIMI logo")</script>
</svg>
''', 'fails Tiny PS: SVG 1.1 without baseProfile, no title, x/y, not square, external image, script')
    write('filter.sieve', f'''require ["fileinto", "reject", "envelope", "variables", "vacation", "imap4flags", "body"];

if header :contains "Authentication-Results" "dmarc=fail" {{
    reject "DMARC failure";
    stop;
}}
if address :is :domain "from" "example.invalid" {{
    fileinto "Junk";
    stop;
}}
if body :text :contains "password expires" {{
    addflag "\\\\Flagged";
    fileinto "Suspicious";
}}
if envelope :matches "to" "*+*@{DOMAIN}" {{
    set :lower "tag" "${{2}}";
    fileinto "Tagged/${{tag}}";
}}
if header :matches "subject" "Out of office*" {{
    discard;
}}
vacation :days 7 :subject "Away" :addresses ["john.doe@{DOMAIN}"] "Back on Monday.";
''', 'RFC 5228 with fileinto, reject, envelope, variables, vacation, imap4flags, body')
    write('filter_broken.sieve', '''require "fileinto";
if header :contains "subject" "test" {
    fileinto "Test"
}
redirect :unknown "postmaster@example.invalid";
''', 'missing semicolon after fileinto, unknown tag on redirect')
    queue = ['4cZ1wQ0x3Bz9vM', '4cZ1wR2y4Cz8wN', '4cZ1wS4z5Dz7xP', '4cZ1wT6a6Fz6yQ']
    lines = [
        f'Dec 18 09:13:58 mail postfix/smtpd[2201]: connect from attacker.example.invalid[203.0.113.66]',
        f'Dec 18 09:13:59 mail postfix/smtpd[2201]: warning: attacker.example.invalid[203.0.113.66]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=john.doe@{DOMAIN}',
        f'Dec 18 09:14:00 mail postfix/smtpd[2201]: warning: attacker.example.invalid[203.0.113.66]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=jane.doe@{DOMAIN}',
        f'Dec 18 09:14:01 mail postfix/smtpd[2201]: NOQUEUE: reject: RCPT from attacker.example.invalid[203.0.113.66]: 554 5.7.1 Service unavailable; Client host [203.0.113.66] blocked using zen.spamhaus.example; from=<bounce@example.invalid> to=<john.doe@{DOMAIN}> proto=ESMTP helo=<attacker.example.invalid>',
        f'Dec 18 09:14:01 mail postfix/smtpd[2201]: disconnect from attacker.example.invalid[203.0.113.66] ehlo=1 auth=0/2 mail=1 rcpt=0/1 quit=1 commands=3/6',
        f'Dec 18 09:20:00 mail postfix/smtpd[2210]: connect from relay.{DOMAIN}[192.0.2.10]',
        f'Dec 18 09:20:00 mail postfix/smtpd[2210]: Anonymous TLS connection established from relay.{DOMAIN}[192.0.2.10]: TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)',
        f'Dec 18 09:20:00 mail postfix/smtpd[2210]: {queue[0]}: client=relay.{DOMAIN}[192.0.2.10]',
        f'Dec 18 09:20:00 mail postfix/cleanup[2211]: {queue[0]}: message-id=<lorem-1@{DOMAIN}>',
        f'Dec 18 09:20:00 mail postfix/qmgr[1100]: {queue[0]}: from=<jane.doe@{DOMAIN}>, size=2048, nrcpt=1 (queue active)',
        f'Dec 18 09:20:01 mail postfix/smtp[2212]: {queue[0]}: to=<john.doe@{RECEIVER}>, relay=mx.{RECEIVER}[192.0.2.30]:25, delay=1.1, delays=0.1/0/0.5/0.5, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as 4cZ1x00000z1)',
        f'Dec 18 09:20:01 mail postfix/qmgr[1100]: {queue[0]}: removed',
        f'Dec 18 09:25:00 mail postfix/pickup[1101]: {queue[1]}: uid=1000 from=<john.doe@{DOMAIN}>',
        f'Dec 18 09:25:00 mail postfix/cleanup[2211]: {queue[1]}: message-id=<lorem-2@{DOMAIN}>',
        f'Dec 18 09:25:00 mail postfix/qmgr[1100]: {queue[1]}: from=<john.doe@{DOMAIN}>, size=1024, nrcpt=1 (queue active)',
        f'Dec 18 09:25:30 mail postfix/smtp[2220]: {queue[1]}: to=<nobody@{RECEIVER}>, relay=mx.{RECEIVER}[192.0.2.30]:25, delay=30, delays=0/0/0.4/29, dsn=5.1.1, status=bounced (host mx.{RECEIVER}[192.0.2.30] said: 550 5.1.1 <nobody@{RECEIVER}>: Recipient address rejected: User unknown (in reply to RCPT TO command))',
        f'Dec 18 09:25:30 mail postfix/bounce[2221]: {queue[1]}: sender non-delivery notification: {queue[2]}',
        f'Dec 18 09:25:30 mail postfix/qmgr[1100]: {queue[1]}: removed',
        f'Dec 18 09:30:00 mail postfix/pickup[1101]: {queue[3]}: uid=1000 from=<john.doe@{DOMAIN}>',
        f'Dec 18 09:30:00 mail postfix/qmgr[1100]: {queue[3]}: from=<john.doe@{DOMAIN}>, size=1024, nrcpt=1 (queue active)',
        f'Dec 18 09:30:05 mail postfix/smtp[2230]: Untrusted TLS connection established to backup.mx.{DOMAIN}[192.0.2.25]:25: TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)',
        f'Dec 18 09:30:05 mail postfix/smtp[2230]: {queue[3]}: to=<ops@{DOMAIN}>, relay=backup.mx.{DOMAIN}[192.0.2.25]:25, delay=5, delays=0/0/5/0, dsn=4.7.5, status=deferred (Server certificate not verified)',
        f'Dec 18 09:35:00 mail postfix/anvil[1102]: statistics: max connection rate 12/60s for (smtp:203.0.113.66) at Dec 18 09:13:58',
    ]
    write('postfix.log', '\n'.join(lines) + '\n',
          'syslog maillog: SASL brute force and RBL reject from 203.0.113.66, sent, bounced (with DSN), deferred on TLS verification (matches tls_rpt.json), anvil stats')


def parse_report(path):
    try:
        result = parsedmarc.parse_report_file(str(path), offline=True)
    except (parsedmarc.ParserError, parsedmarc.InvalidDMARCReport) as error:
        return {'error': f'{type(error).__name__}: {error}'[:200]}
    report = result['report']
    summary = {'report_type': result['report_type']}
    if result['report_type'] == 'aggregate':
        summary |= {'policy': report['policy_published']['p'], 'records': [
            {'ip': r['source']['ip_address'], 'count': r['count'], 'disposition': r['policy_evaluated']['disposition'],
             'dkim': r['policy_evaluated']['dkim'], 'spf': r['policy_evaluated']['spf'],
             'override': [o['type'] for o in r['policy_evaluated']['policy_override_reasons']]} for r in report['records']]}
    elif result['report_type'] == 'failure':
        summary |= {'feedback_type': report['feedback_type'], 'source_ip': report['source']['ip_address'], 'auth_failure': report.get('auth_failure'),
                    'delivery_result': report.get('delivery_result'), 'reported_domain': report['reported_domain'],
                    'sample_headers_only': report['sample_headers_only']}
    elif result['report_type'] == 'smtp_tls':
        summary |= {'policies': [{'domain': p['policy_domain'], 'type': p['policy_type'], 'ok': p['successful_session_count'],
                                  'failed': p['failed_session_count'], 'failures': [d['result_type'] for d in p.get('failure_details', [])]}
                                 for p in report['policies']]}
    else:
        raise ValueError(f'{path.name}: unknown parsedmarc report_type {result["report_type"]}')
    return summary


def parse_sieve(path):
    parser = sievelib.parser.Parser()
    if parser.parse(path.read_text()):
        return {'ok': True, 'commands': [c.name for c in parser.result]}
    return {'ok': False, 'error': parser.error}


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    dmarc_aggregate()
    failure_and_abuse_reports()
    tls_rpt()
    policy()
    expected = {}
    for name, what in written.items():
        path = out / name
        entry = {'what': what}
        if name.endswith(('.eml', '.xml', '.gz', '.zip', 'tls_rpt.json')):
            entry['parsedmarc 11.3.0'] = parse_report(path)
        elif name.endswith('.sieve'):
            entry['sievelib 1.7.0'] = parse_sieve(path)
        expected[name] = entry
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    for name, entry in expected.items():
        print(name, json.dumps({k: v for k, v in entry.items() if k != 'what'})[:400])
