#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy"]
# ///
# Cleartext logins (user jane, password p4ssw0rd) for credential extractors (tshark -z credentials, NetworkMiner, dsniff):
# FTP, Telnet (option negotiation, char-by-char echo), SMTP AUTH PLAIN and AUTH LOGIN, IMAP LOGIN, POP3 USER/PASS,
# LDAP simple bind (BER by hand), and SMTP STARTTLS stripping: a man in the middle rewrites STARTTLS in the EHLO reply to
# XXXXXXXA, the client then sends AUTH in the clear.
# tshark's credentials tap and dissector fields in expected.json (network/pcap/expected.json, key per capture).
import base64
import json
import subprocess

from pcaplib import CLIENT, SERVER, pcap_dir, tcp_exchange, tshark_env, tshark_version, write

USER, PASSWORD = 'jane', 'p4ssw0rd'
PLAIN = base64.b64encode(f'\0{USER}\0{PASSWORD}'.encode()).decode()


def lines(*items):
    """(from_client, text) with CRLF line ends."""
    return [(from_client, text.replace('\n', '\r\n').encode()) for from_client, text in items]


ftp = lines((False, '220 ftp.test-files.example FTP server ready\n'), (True, f'USER {USER}\n'), (False, f'331 Password required for {USER}\n'),
            (True, f'PASS {PASSWORD}\n'), (False, f'230 User {USER} logged in\n'), (True, 'PWD\n'), (False, '257 "/home/jane" is the current directory\n'),
            (True, 'QUIT\n'), (False, '221 Goodbye\n'))

IAC, DO, WILL, WONT, DONT = 255, 253, 251, 252, 254
ECHO, SGA, TTYPE, NAWS = 1, 3, 24, 31
telnet = [(False, bytes([IAC, DO, TTYPE, IAC, DO, NAWS, IAC, WILL, ECHO, IAC, WILL, SGA])),
          (True, bytes([IAC, WONT, TTYPE, IAC, WONT, NAWS, IAC, DO, ECHO, IAC, DO, SGA])),
          (False, b'\r\nDebian GNU/Linux 13\r\nlogin: ')]
for char in USER:
    telnet += [(True, char.encode()), (False, char.encode())]  # server echoes each character
telnet += [(True, b'\r\n'), (False, b'\r\nPassword: ')]
telnet += [(True, char.encode()) for char in PASSWORD]  # no echo for the password
telnet += [(True, b'\r\n'), (False, b'\r\nLast login: Mon Jun 24 11:00:00 2013\r\njane@host:~$ '), (True, b'exit\r\n'), (False, b'logout\r\n')]

smtp_plain = lines((False, '220 mail.test-files.example ESMTP\n'), (True, 'EHLO client.test-files.example\n'),
                   (False, '250-mail.test-files.example\n250-AUTH PLAIN LOGIN\n250 8BITMIME\n'), (True, f'AUTH PLAIN {PLAIN}\n'),
                   (False, '235 2.7.0 Authentication successful\n'), (True, 'QUIT\n'), (False, '221 2.0.0 Bye\n'))
smtp_login = lines((False, '220 mail.test-files.example ESMTP\n'), (True, 'EHLO client.test-files.example\n'),
                   (False, '250-mail.test-files.example\n250-AUTH PLAIN LOGIN\n250 8BITMIME\n'), (True, 'AUTH LOGIN\n'),
                   (False, '334 VXNlcm5hbWU6\n'), (True, base64.b64encode(USER.encode()).decode() + '\n'),
                   (False, '334 UGFzc3dvcmQ6\n'), (True, base64.b64encode(PASSWORD.encode()).decode() + '\n'),
                   (False, '235 2.7.0 Authentication successful\n'), (True, 'QUIT\n'), (False, '221 2.0.0 Bye\n'))
imap = lines((False, '* OK [CAPABILITY IMAP4rev1 LOGIN-REFERRALS AUTH=PLAIN] imap.test-files.example ready\n'),
             (True, f'a1 LOGIN {USER} {PASSWORD}\n'), (False, 'a1 OK [CAPABILITY IMAP4rev1] Logged in\n'), (True, 'a2 SELECT INBOX\n'),
             (False, '* 3 EXISTS\n* 0 RECENT\na2 OK [READ-WRITE] Select completed\n'), (True, 'a3 LOGOUT\n'), (False, '* BYE\na3 OK Logout completed\n'))
pop3 = lines((False, '+OK pop3.test-files.example ready\n'), (True, f'USER {USER}\n'), (False, '+OK\n'), (True, f'PASS {PASSWORD}\n'),
             (False, '+OK Logged in\n'), (True, 'STAT\n'), (False, '+OK 3 4096\n'), (True, 'QUIT\n'), (False, '+OK Bye\n'))


def ber(tag, value):
    assert len(value) < 128
    return bytes([tag, len(value)]) + value


def ldap_message(message_id, operation):
    return ber(0x30, ber(0x02, bytes([message_id])) + operation)


BIND_DN = b'cn=jane,ou=people,dc=test-files,dc=example'
ldap = [(True, ldap_message(1, ber(0x60, ber(0x02, b'\x03') + ber(0x04, BIND_DN) + ber(0x80, PASSWORD.encode())))),  # bindRequest, simple
        (False, ldap_message(1, ber(0x61, ber(0x0A, b'\x00') + ber(0x04, b'') + ber(0x04, b'')))),  # bindResponse success
        (True, ldap_message(2, bytes([0x42, 0x00])))]  # unbindRequest

stripped = lines((False, '220 mail.test-files.example ESMTP\n'), (True, 'EHLO client.test-files.example\n'),
                 (False, '250-mail.test-files.example\n250-XXXXXXXA\n250-AUTH PLAIN LOGIN\n250 8BITMIME\n'),  # STARTTLS overwritten in transit
                 (True, f'AUTH PLAIN {PLAIN}\n'), (False, '235 2.7.0 Authentication successful\n'), (True, 'QUIT\n'), (False, '221 2.0.0 Bye\n'))

FIELDS = ['ftp.request.arg', 'imap.request.username', 'imap.request.password', 'pop.request.parameter', 'smtp.auth.username',
          'smtp.auth.password', 'smtp.auth.username_password', 'ldap.simple']


def tshark_credentials(path):
    env = tshark_env()
    tap = subprocess.run(['tshark', '-n', '-r', str(path), '-q', '-z', 'credentials'], capture_output=True, text=True, check=True, env=env).stdout
    rows = [' '.join(line.split()) for line in tap.splitlines() if line[:1].isdigit()]
    fields = subprocess.run(['tshark', '-n', '-r', str(path), '-T', 'fields', '-E', 'occurrence=a', *[x for f in FIELDS for x in ('-e', f)]],
                            capture_output=True, text=True, check=True, env=env).stdout
    seen = {}
    for line in fields.splitlines():
        for field, value in zip(FIELDS, line.split('\t')):
            if value:
                seen.setdefault(field, []).append(value)
    return {'-z credentials': rows, 'fields': seen}


if __name__ == '__main__':
    packets = []
    for sport, dport, exchange in ((40021, 21, ftp), (40023, 23, telnet), (40025, 25, smtp_plain), (40026, 587, smtp_login),
                                   (40143, 143, imap), (40110, 110, pop3), (40389, 389, ldap)):
        packets += tcp_exchange(CLIENT, SERVER, sport, dport, exchange)
    write('cleartext_credentials.pcap', packets)
    write('smtp_starttls_stripping.pcap', tcp_exchange(CLIENT, SERVER, 40027, 25, stripped))
    version = tshark_version()
    if version:
        expected_path = pcap_dir / 'expected.json'
        expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}
        for name in ('cleartext_credentials.pcap', 'smtp_starttls_stripping.pcap'):
            expected[name] = {'user': USER, 'password': PASSWORD, version: tshark_credentials(pcap_dir / name)}
        expected_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
