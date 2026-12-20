#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy", "cryptography"]
# ///
# Real TLS 1.2 sessions run in memory (Python ssl), written to pcap/tls/:
# - tls12_rsa_key_exchange.pcap: AES128-GCM-SHA256 with crypto/certificate/self_signed_rsa2048; decrypt with the private key:
#   tshark -o 'uat:rsa_keys:"crypto/certificate/self_signed_rsa2048_key.pem",""'
# - mtls_client_certificate.pcap: ECDHE-ECDSA with the chain leaf; jane's client certificate (issued here by the chain
#   intermediate, saved as mtls_client_jane_*.pem) accepted, then a connection without one rejected; mtls_keylog.txt
# - failed_handshakes_invalid_certificates.pcap: one connection per loadable crypto/certificate/invalid/ certificate; the
#   ClientHello and the alert are a real OpenSSL client's (trusting the chain root, host test-files.example), the server
#   flight (ServerHello, Certificate, ServerHelloDone) is built here. Verify errors and alerts in expected.json; certificates
#   OpenSSL accepts end in unexpected_message (no ServerKeyExchange).
# Random per run: TLS randoms, keys and the client certificate.
import datetime
import json
import ssl
import struct
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pcaplib import CLIENT, SERVER, pcap_dir, tcp_exchange, tshark_env, tshark_version, write

repo = Path(__file__).resolve().parent.parent.parent
chain = repo / 'crypto' / 'certificate' / 'chain'
invalid = repo / 'crypto' / 'certificate' / 'invalid'
rsa_cert, rsa_key = repo / 'crypto' / 'certificate' / 'self_signed_rsa2048_cert.pem', repo / 'crypto' / 'certificate' / 'self_signed_rsa2048_key.pem'
out = pcap_dir / 'tls'
HOST = 'test-files.example'
MSS = 1448
REQUEST = b'GET /data/countryinfo.json HTTP/1.1\r\nHost: test-files.example\r\nUser-Agent: test-files\r\nConnection: close\r\n\r\n'
RESPONSE = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{"country": "NO", "ok": 1}\n'


class Pair:
    """Client and server SSLObjects over memory BIOs; every flight is recorded as (from_client, bytes)."""

    def __init__(self, client_context, server_context):
        self.bios = [ssl.MemoryBIO() for _ in range(4)]
        c_in, c_out, s_in, s_out = self.bios
        self.client = client_context.wrap_bio(c_in, c_out, server_hostname=HOST)
        self.server = server_context.wrap_bio(s_in, s_out, server_side=True)
        self.flights = []

    def pump(self):
        c_in, c_out, s_in, s_out = self.bios
        moved = False
        for source, target, from_client in ((c_out, s_in, True), (s_out, c_in, False)):
            data = source.read()
            if data:
                self.flights.append((from_client, data))
                target.write(data)
                moved = True
        return moved

    def handshake(self):
        """Returns None, or the first side's ssl.SSLError as text after the alert was delivered."""
        done = {'client': False, 'server': False}
        while not all(done.values()):
            for name, side in (('client', self.client), ('server', self.server)):
                if done[name]:
                    continue
                try:
                    side.do_handshake()
                    done[name] = True
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLError as error:
                    self.pump()
                    return f'{name}: {error.reason or error}'
            if not self.pump() and not all(done.values()):
                raise RuntimeError('handshake stalled')
        self.pump()
        return None

    def http(self):
        self.client.write(REQUEST)
        self.pump()
        assert self.server.read(65536) == REQUEST
        self.server.write(RESPONSE)
        self.pump()
        assert self.client.read(65536) == RESPONSE
        return self


def client_context(cafile, keylog=None, maximum=ssl.TLSVersion.TLSv1_2, ciphers=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile)
    context.maximum_version = maximum
    if ciphers:
        context.set_ciphers(ciphers)
    if keylog:
        context.keylog_filename = str(keylog)
    return context


def server_context(cert, key, ciphers=None, client_ca=None, maximum=ssl.TLSVersion.TLSv1_2):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.maximum_version = maximum
    if ciphers:
        context.set_ciphers(ciphers)
    if client_ca:
        context.load_verify_locations(client_ca)
        context.verify_mode = ssl.CERT_REQUIRED
    return context


def rsa_session():
    pair = Pair(client_context(rsa_cert, ciphers='AES128-GCM-SHA256'), server_context(rsa_cert, rsa_key, ciphers='AES128-GCM-SHA256'))
    assert pair.handshake() is None
    assert pair.client.cipher()[0] == 'AES128-GCM-SHA256'
    pair.http()
    return tcp_exchange(CLIENT, SERVER, 49301, 443, pair.flights, mss=MSS)


def client_certificate():
    issuer = x509.load_pem_x509_certificate((chain / 'intermediate_ca_cert.pem').read_bytes())
    issuer_key = serialization.load_pem_private_key((chain / 'intermediate_ca_key.pem').read_bytes(), None)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'jane'),
                                                               x509.NameAttribute(NameOID.EMAIL_ADDRESS, 'jane@test-files.example')]))
            .issuer_name(issuer.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.RFC822Name('jane@test-files.example')]), critical=False)
            .sign(issuer_key, hashes.SHA256()))
    cert_path, key_path = out / 'mtls_client_jane_cert.pem', out / 'mtls_client_jane_key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + issuer.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


def mtls_sessions():
    keylog = out / 'mtls_keylog.txt'
    keylog.unlink(missing_ok=True)
    cert_path, key_path = client_certificate()
    ciphers = 'ECDHE-ECDSA-AES128-GCM-SHA256'
    server = server_context(chain / 'fullchain.pem', chain / 'leaf_key.pem', ciphers=ciphers, client_ca=chain / 'root_ca_cert.pem')
    with_cert = client_context(chain / 'root_ca_cert.pem', keylog, ciphers=ciphers)
    with_cert.load_cert_chain(cert_path, key_path)
    accepted = Pair(with_cert, server)
    assert accepted.handshake() is None
    assert accepted.server.getpeercert()['subject'][0][0] == ('commonName', 'jane')
    accepted.http()
    rejected = Pair(client_context(chain / 'root_ca_cert.pem', keylog, ciphers=ciphers), server)
    error = rejected.handshake()
    packets = tcp_exchange(CLIENT, SERVER, 49311, 443, accepted.flights, mss=MSS) + tcp_exchange(CLIENT, SERVER, 49312, 443, rejected.flights, mss=MSS)
    return packets, {'accepted': 'client certificate CN=jane', 'rejected without client certificate': error}


# --- failed handshakes

ALERTS = {10: 'unexpected_message', 40: 'handshake_failure', 42: 'bad_certificate', 43: 'unsupported_certificate', 44: 'certificate_revoked', 45: 'certificate_expired',
          46: 'certificate_unknown', 47: 'illegal_parameter', 48: 'unknown_ca', 50: 'decode_error', 51: 'decrypt_error', 80: 'internal_error'}


def record(content_type, body):
    return struct.pack('>BHH', content_type, 0x0303, len(body)) + body


def handshake_message(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, 'big') + body


def certificates_der(path):
    data = path.read_bytes()
    if path.suffix == '.der':
        return [data]  # sent as is, trailing data included
    blocks = [block for block in data.split(b'-----END CERTIFICATE-----') if b'-----BEGIN CERTIFICATE-----' in block]
    if not blocks:
        raise ValueError('no CERTIFICATE PEM block')
    ders = [x509.load_pem_x509_certificate(block + b'-----END CERTIFICATE-----\n').public_bytes(serialization.Encoding.DER) for block in blocks]
    if len(ders) == 1:
        ders.append(x509.load_pem_x509_certificate((chain / 'intermediate_ca_cert.pem').read_bytes()).public_bytes(serialization.Encoding.DER))
    return ders


def server_flight(client_hello, ders):
    offered = client_hello[5:]
    random = bytes(range(32))
    extensions = b'\xff\x01\x00\x01\x00' + (b'\x00\x17\x00\x00' if b'\x00\x17\x00\x00' in offered else b'') + b'\x00\x0b\x00\x02\x01\x00'
    server_hello = struct.pack('>H', 0x0303) + random + b'\x00' + struct.pack('>HB', 0xC02B, 0) + struct.pack('>H', len(extensions)) + extensions
    certificate_list = b''.join(len(der).to_bytes(3, 'big') + der for der in ders)
    certificate = len(certificate_list).to_bytes(3, 'big') + certificate_list
    return record(22, handshake_message(2, server_hello) + handshake_message(11, certificate) + handshake_message(14, b''))


def failed_handshake(path):
    context = client_context(chain / 'root_ca_cert.pem', ciphers='ECDHE-ECDSA-AES128-GCM-SHA256')
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(incoming, outgoing, server_hostname=HOST)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    client_hello = outgoing.read()
    flight = server_flight(client_hello, certificates_der(path))
    incoming.write(flight)
    try:
        client.do_handshake()
        result = {'verify': 'handshake continued'}
    except ssl.SSLCertVerificationError as error:
        result = {'verify': f'{error.verify_code} {error.verify_message}'}
    except ssl.SSLError as error:
        if error.reason == 'UNEXPECTED_MESSAGE':  # the certificate was accepted; the built flight has no ServerKeyExchange
            result = {'verify': 'passed (chain and host name); then unexpected ServerHelloDone, as no ServerKeyExchange was built'}
        else:
            result = {'verify': f'ssl error: {error.reason}'}
    alert = outgoing.read()
    if alert[:1] == b'\x15':
        result['alert'] = ALERTS.get(alert[6], str(alert[6]))
    flights = [(True, client_hello), (False, flight)] + ([(True, alert)] if alert else [])
    return flights, result


def failed_handshakes():
    packets, results, port = [], {}, 49400
    for path in sorted(invalid.iterdir()):
        try:
            flights, result = failed_handshake(path)
        except ValueError as error:  # certificates_der(): not a loadable certificate
            results[path.name] = {'skipped': f'not loadable: {str(error)[:80]}'}
            continue
        packets += tcp_exchange(CLIENT, SERVER, port, 443, flights, mss=MSS)
        results[path.name] = result | {'client port': port}
        port += 1
    return packets, results


def tshark_check(path, options, display_filter):
    env = tshark_env()
    result = subprocess.run(['tshark', '-n', '-r', str(path), *options, '-Y', display_filter, '-T', 'fields', '-e', 'frame.number', '-e', '_ws.col.info'],
                            capture_output=True, text=True, check=True, env=env, cwd=repo)
    return [' '.join(line.split()) for line in result.stdout.splitlines()]


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    write('tls/tls12_rsa_key_exchange.pcap', rsa_session())
    packets, mtls = mtls_sessions()
    write('tls/mtls_client_certificate.pcap', packets)
    packets, failures = failed_handshakes()
    write('tls/failed_handshakes_invalid_certificates.pcap', packets)
    expected_path = out / 'expected.json'
    expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}  # application_sessions.py adds its own keys
    expected |= {'openssl': ssl.OPENSSL_VERSION, 'mtls_client_certificate.pcap': mtls, 'failed_handshakes_invalid_certificates.pcap': failures}
    version = tshark_version()
    if version:
        expected['tls12_rsa_key_exchange.pcap'] = {version: tshark_check(out / 'tls12_rsa_key_exchange.pcap',
                                                                       ['-o', f'uat:rsa_keys:"{rsa_key.relative_to(repo)}",""'], 'http')}
        expected['mtls_client_certificate.pcap'][version] = tshark_check(out / 'mtls_client_certificate.pcap',
                                                                         ['-o', f'tls.keylog_file:{(out / "mtls_keylog.txt").relative_to(repo)}'],
                                                                         'http || tls.handshake.type == 11 || tls.alert_message')
    expected_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
    print(json.dumps(expected, indent=1))
