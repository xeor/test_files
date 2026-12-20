#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy"]
# ///
# Wired 802.1X with EAP-MD5 (jane / p4ssw0rd) between supplicant and switch, relayed to RADIUS (shared secret
# radius-s3cret): Access-Request/Challenge/Accept with Message-Authenticator, State and VLAN 10 tunnel attributes; then a PAP
# Access-Request (admin / p4ssw0rd, User-Password hidden with the secret) rejected with Reply-Message. Real authenticators.
# Authenticators, Message-Authenticators, the hidden password and the EAP-MD5 response are rechecked from the capture bytes;
# tshark 5.0 ignores -o radius.shared_secret (a password preference), so its User_Password is the empty-secret decode.
import hashlib
import hmac
import json
import struct
import subprocess

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from pcaplib import pcap_dir, tshark_env, tshark_version, write

SECRET, USER, PASSWORD = b'radius-s3cret', b'jane', b'p4ssw0rd'
SUPPLICANT, SWITCH = '02:00:00:00:01:10', '02:00:00:00:01:01'
PAE_GROUP = '01:80:c2:00:00:03'
NAS, RADIUS = '192.0.2.2', '198.51.100.12'
NAS_MAC, RADIUS_MAC = '02:00:00:00:01:02', '02:00:00:00:01:12'
CHALLENGE = hashlib.md5(b'test-files eap-md5 challenge').digest()
NAME = 'test-files.example-radius'


def eap(code, identifier, kind=None, data=b''):
    body = (bytes([kind]) + data) if kind is not None else b''
    return struct.pack('>BBH', code, identifier, 4 + len(body)) + body


def eapol(kind, body=b''):
    return Ether(src=SWITCH if kind == 0 and body[:1] in (b'\x01', b'\x03', b'\x04') else SUPPLICANT, dst=PAE_GROUP, type=0x888E) / Raw(
        struct.pack('>BBH', 2, kind, len(body)) + body)


def attribute(number, value):
    return bytes([number, 2 + len(value)]) + value


def hide_password(password, authenticator):
    padded = password + bytes(-len(password) % 16)
    out, previous = b'', authenticator
    for i in range(0, len(padded), 16):
        block = bytes(a ^ b for a, b in zip(padded[i:i + 16], hashlib.md5(SECRET + previous).digest()))
        out, previous = out + block, block
    return out


def radius_request(code, identifier, authenticator, attributes, message_authenticator=True):
    """Access-Request: Message-Authenticator is HMAC-MD5 over the packet with the attribute zeroed (RFC 3579)."""
    if message_authenticator:
        attributes += attribute(80, bytes(16))
    packet = struct.pack('>BBH', code, identifier, 20 + len(attributes)) + authenticator + attributes
    if message_authenticator:
        packet = packet[:-16] + hmac.new(SECRET, packet, hashlib.md5).digest()
    return packet


def radius_response(code, identifier, request_authenticator, attributes):
    """Response: Message-Authenticator over the packet with the Request Authenticator, then the Response Authenticator (RFC 2865)."""
    attributes += attribute(80, bytes(16))
    length = 20 + len(attributes)
    draft = struct.pack('>BBH', code, identifier, length) + request_authenticator + attributes
    attributes = attributes[:-16] + hmac.new(SECRET, draft, hashlib.md5).digest()
    response_authenticator = hashlib.md5(struct.pack('>BBH', code, identifier, length) + request_authenticator + attributes + SECRET).digest()
    return struct.pack('>BBH', code, identifier, length) + response_authenticator + attributes


def to_radius(packet, sport=41812):
    return Ether(src=NAS_MAC, dst=RADIUS_MAC) / IP(src=NAS, dst=RADIUS) / UDP(sport=sport, dport=1812) / Raw(packet)


def from_radius(packet, dport=41812):
    return Ether(src=RADIUS_MAC, dst=NAS_MAC) / IP(src=RADIUS, dst=NAS) / UDP(sport=1812, dport=dport) / Raw(packet)


def nas_attributes(user):
    return (attribute(1, user) + attribute(4, bytes(map(int, NAS.split('.')))) + attribute(5, struct.pack('>I', 10))
            + attribute(61, struct.pack('>I', 15)) + attribute(31, SUPPLICANT.replace(':', '-').upper().encode()) + attribute(30, SWITCH.replace(':', '-').upper().encode()))


def capture():
    identity_request = eap(1, 1, 1)
    identity_response = eap(2, 1, 1, USER)
    md5_request = eap(1, 2, 4, bytes([16]) + CHALLENGE + NAME.encode())
    md5_response = eap(2, 2, 4, bytes([16]) + hashlib.md5(bytes([2]) + PASSWORD + CHALLENGE).digest())  # MD5(id || password || challenge)
    success = eap(3, 2)
    state = attribute(24, b'test-files-state-1')

    authenticator1 = hashlib.md5(b'request 1').digest()
    request1 = radius_request(1, 1, authenticator1, nas_attributes(USER) + attribute(79, identity_response))
    challenge = radius_response(11, 1, authenticator1, attribute(79, md5_request) + state)
    authenticator2 = hashlib.md5(b'request 2').digest()
    request2 = radius_request(1, 2, authenticator2, nas_attributes(USER) + attribute(79, md5_response) + state)
    accept = radius_response(2, 2, authenticator2, attribute(79, success) + attribute(64, b'\x00\x00\x00\x0d') + attribute(65, b'\x00\x00\x00\x06')
                             + attribute(81, b'10'))  # Tunnel-Type VLAN, Tunnel-Medium-Type 802, Tunnel-Private-Group-Id 10

    authenticator3 = hashlib.md5(b'request 3').digest()
    pap = radius_request(1, 3, authenticator3, attribute(1, b'admin') + attribute(2, hide_password(PASSWORD, authenticator3))
                         + attribute(4, bytes(map(int, NAS.split('.')))) + attribute(6, struct.pack('>I', 6)), message_authenticator=False)  # Service-Type Administrative
    reject = radius_response(3, 3, authenticator3, attribute(18, b'Authentication failed'))

    return [eapol(1), eapol(0, identity_request), eapol(0, identity_response), to_radius(request1), from_radius(challenge), eapol(0, md5_request),
            eapol(0, md5_response), to_radius(request2), from_radius(accept), eapol(0, success), to_radius(pap, 41813), from_radius(reject, 41813)]


def dissect(path):
    env = tshark_env()
    fields = ['eap.code', 'eap.type', 'eap.identity', 'radius.code', 'radius.User_Password', 'radius.Message_Authenticator', 'radius.authenticator',
              'radius.Tunnel_Private_Group_Id', 'radius.Reply_Message']
    known = subprocess.run(['tshark', '-G', 'fields'], capture_output=True, text=True, check=True, env=env).stdout
    names = {line.split('\t')[2] for line in known.splitlines() if line.count('\t') >= 2}
    fields = [field for field in fields if field in names]
    values = subprocess.run(['tshark', '-n', '-r', str(path), '-o', f'radius.shared_secret:{SECRET.decode()}', '-T', 'fields', '-E', 'occurrence=a',
                             '-E', 'aggregator=,', *[x for f in fields for x in ('-e', f)]], capture_output=True, text=True, check=True, env=env)
    seen = {field: [] for field in fields}
    for line in values.stdout.splitlines():
        for field, value in zip(fields, line.split('\t')):
            if value and value not in seen[field]:
                seen[field].append(value)
    expert = subprocess.run(['tshark', '-n', '-r', str(path), '-o', f'radius.shared_secret:{SECRET.decode()}', '-q', '-z', 'expert,warn'],
                            capture_output=True, text=True, check=True, env=env).stdout
    warnings = [' '.join(line.split()) for line in expert.splitlines() if line.split()[:1] and line.split()[0].isdigit()]
    return {'fields (distinct)': seen, 'expert warnings and errors': warnings}


def attributes_of(packet):
    found, offset = [], 20
    while offset < len(packet):
        kind, length = packet[offset], packet[offset + 1]
        found.append((kind, packet[offset + 2:offset + length], offset))
        offset += length
    return found


def verify(packets):
    """Recheck the RADIUS and EAP-MD5 cryptography from the bytes as written."""
    radius = [(bytes(p[UDP].payload), p[UDP].dport == 1812) for p in packets if UDP in p]
    requests, results = {}, []
    for packet, is_request in radius:
        code, identifier = packet[0], packet[1]
        attributes = attributes_of(packet)
        if is_request:
            requests[identifier] = packet[4:20]
            for kind, value, offset in attributes:
                if kind == 80:
                    zeroed = packet[:offset + 2] + bytes(16) + packet[offset + 18:]
                    assert hmac.new(SECRET, zeroed, hashlib.md5).digest() == value
                    results.append(f'request {identifier}: Message-Authenticator ok')
                if kind == 2:
                    key = hashlib.md5(SECRET + packet[4:20]).digest()
                    clear = bytes(a ^ b for a, b in zip(value, key)).rstrip(b'\0')
                    assert clear == PASSWORD
                    results.append(f'request {identifier}: User-Password = {clear.decode()}')
        else:
            request_authenticator = requests[identifier]
            assert hashlib.md5(packet[:4] + request_authenticator + packet[20:] + SECRET).digest() == packet[4:20]
            results.append(f'response {identifier} (code {code}): Response Authenticator ok')
            for kind, value, offset in attributes:
                if kind == 80:
                    zeroed = packet[:4] + request_authenticator + packet[20:offset + 2] + bytes(16) + packet[offset + 18:]
                    assert hmac.new(SECRET, zeroed, hashlib.md5).digest() == value
                    results.append(f'response {identifier}: Message-Authenticator ok')
                if kind == 79 and value[0] == 1 and value[4] == 4:
                    challenge = value[6:22]
                    responses = [v for p, r in radius if r for k, v, _ in attributes_of(p) if k == 79 and v[0] == 2 and v[4] == 4]
                    assert responses[0][6:22] == hashlib.md5(bytes([responses[0][1]]) + PASSWORD + challenge).digest()
                    results.append(f'EAP-MD5 response matches challenge {identifier} with {PASSWORD.decode()}')
    return results


if __name__ == '__main__':
    name = '8021x_eap_md5_radius_pap.pcap'
    packets = capture()
    write(name, packets, gap=0.01)
    checks = verify(packets)
    version = tshark_version()
    if version:
        expected_path = pcap_dir / 'expected.json'
        expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}
        expected[name] = {'radius shared secret': SECRET.decode(), 'user': USER.decode(), 'password': PASSWORD.decode(), 'verified by radius_8021x.py': checks,
                          version: dissect(pcap_dir / name)}
        expected_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
        print(json.dumps(expected[name], indent=1))
