#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy", "cryptography"]
# ///
# IDS test captures in pcap/attack/ (documentation addresses, harmless payloads; attacker 203.0.113.66, victim 192.0.2.99):
# ARP spoofing of the gateway; ICMP tunnel (lorem1.txt in echo payloads); HTTP beacon every 60 s +-20 % jitter; DGA lookups
# (seeded, .example, NXDOMAIN); TCP evasion: overlapping segments with conflicting bytes, out-of-order and retransmitted
# segments; RST injection (in-window, wrong TTL) on a session that continues; DNS ANY and NTP monlist amplification with a
# spoofed source; testmyids response (uid=0(root)); EICAR over HTTP plain, gzip and chunked.
# Encapsulation in pcap/encapsulation/: VXLAN, Geneve, GRE, MPLS (two labels), PPPoE discovery + session, IPsec ESP
# (AES-CBC + HMAC-SHA1-96, keys in expected.json: tshark -o esp.enable_encryption_decode:TRUE with the esp_sa UAT).
# tshark protocols and analysis flags in pcap/attack/expected.json and pcap/encapsulation/expected.json.
import gzip
import hashlib
import hmac
import json
import random
import struct
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP, GRE
from scapy.layers.l2 import ARP, Ether
from scapy.layers.ppp import PPP, PPPoE, PPPoED, PPPoED_Tags, PPPoETag
from scapy.layers.vxlan import VXLAN
from scapy.contrib.geneve import GENEVE
from scapy.contrib.mpls import MPLS
from scapy.packet import Raw
from scapy.utils import wrpcap

from pcaplib import (ATTACKER, ATTACKER_MAC, CLIENT, CLIENT_MAC, ROUTER, ROUTER_MAC, SERVER, SERVER_MAC, START, SYN_OPTIONS, pcap_dir, tcp_exchange,
                     tshark_env, tshark_version)

repo = Path(__file__).resolve().parent.parent.parent
attack_dir, encapsulation_dir = pcap_dir / 'attack', pcap_dir / 'encapsulation'
VICTIM, RESOLVER, NTP_SERVER = '192.0.2.99', '198.51.100.53', '198.51.100.123'
LOREM = (repo / 'archive_compressed' / '_sourcefiles' / 'lorem1.txt').read_bytes()
EICAR = (repo / 'scanner_test' / 'antivirus' / 'eicar.com').read_bytes()
written = {}


def tcp_exchange_options(*args, **kwargs):
    return tcp_exchange(*args, syn_options=True, **kwargs)


def save(directory, name, packets, gap=0.001, timed=False):
    directory.mkdir(parents=True, exist_ok=True)
    if not timed:
        for index, packet in enumerate(packets):
            packet.time = START + index * gap
    wrpcap(str(directory / name), packets)
    written[directory / name] = directory


def eth(src_mac, dst_mac):
    return Ether(src=src_mac, dst=dst_mac)


def http_get(host, path):
    return f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test-files/1.0\r\nAccept: */*\r\n\r\n'.encode()


def http_response(body, headers=()):
    lines = ['HTTP/1.1 200 OK', *headers]
    if not any(h.lower().startswith('transfer-encoding') for h in headers):
        lines.append(f'Content-Length: {len(body)}')
    return ('\r\n'.join(lines) + '\r\n\r\n').encode() + body


# --- attacks


def arp_spoofing():
    legit = [eth(CLIENT_MAC, 'ff:ff:ff:ff:ff:ff') / ARP(op=1, hwsrc=CLIENT_MAC, psrc=CLIENT, pdst=ROUTER),
             eth(ROUTER_MAC, CLIENT_MAC) / ARP(op=2, hwsrc=ROUTER_MAC, psrc=ROUTER, hwdst=CLIENT_MAC, pdst=CLIENT)]
    spoofed = [eth(ATTACKER_MAC, CLIENT_MAC) / ARP(op=2, hwsrc=ATTACKER_MAC, psrc=ROUTER, hwdst=CLIENT_MAC, pdst=CLIENT) for _ in range(3)]
    spoofed += [eth(ATTACKER_MAC, 'ff:ff:ff:ff:ff:ff') / ARP(op=2, hwsrc=ATTACKER_MAC, psrc=ROUTER, hwdst='ff:ff:ff:ff:ff:ff', pdst=ROUTER)]  # gratuitous
    redirected = [eth(CLIENT_MAC, ATTACKER_MAC) / IP(src=CLIENT, dst='198.51.100.20') / ICMP(id=7, seq=n) / b'ping through the gateway' for n in (1, 2)]
    return legit + spoofed + redirected


def icmp_tunnel():
    packets = []
    for seq, start in enumerate(range(0, len(LOREM), 48), 1):
        chunk = LOREM[start:start + 48]
        packets.append(eth(CLIENT_MAC, ROUTER_MAC) / IP(src=CLIENT, dst=ATTACKER) / ICMP(type=8, id=0x7466, seq=seq) / chunk)
        packets.append(eth(ROUTER_MAC, CLIENT_MAC) / IP(src=ATTACKER, dst=CLIENT) / ICMP(type=0, id=0x7466, seq=seq) / f'ack {seq}'.encode())
    return packets


def beacon():
    rng = random.Random(2013)
    packets, moment = [], START
    for number in range(20):
        session = tcp_exchange_options(CLIENT, ATTACKER, 50000 + number, 80, [(True, http_get('cdn.attacker.example', f'/updates?id=tf-{number:03}')),
                                                                      (False, http_response(b'{"task": "sleep"}'))])
        for index, packet in enumerate(session):
            packet.time = moment + index * 0.01
        packets += session
        moment += 60 * (1 + rng.uniform(-0.2, 0.2))
    return packets


def dga():
    rng = random.Random(0x13062400)
    packets = []
    for number in range(30):
        name = ''.join(rng.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(rng.randint(12, 20))) + '.example'
        resolves = number == 27
        query = eth(CLIENT_MAC, ROUTER_MAC) / IP(src=CLIENT, dst=RESOLVER) / UDP(sport=51000 + number, dport=53) / DNS(id=0x4000 + number, rd=1, qd=DNSQR(qname=name))
        answer = DNS(id=0x4000 + number, qr=1, rd=1, ra=1, rcode=0 if resolves else 3, qd=DNSQR(qname=name),
                     an=DNSRR(rrname=name, ttl=60, rdata=ATTACKER) if resolves else None)
        packets += [query, eth(ROUTER_MAC, CLIENT_MAC) / IP(src=RESOLVER, dst=CLIENT) / UDP(sport=53, dport=51000 + number) / answer]
    return packets


def tcp_evasion():
    to_server = eth(CLIENT_MAC, SERVER_MAC) / IP(src=CLIENT, dst=SERVER)
    to_client = eth(SERVER_MAC, CLIENT_MAC) / IP(src=SERVER, dst=CLIENT)
    sport, c, s = 50080, 1000, 5000
    request = http_get('test-files.example', '/aaaa.html')
    packets = [to_server / TCP(sport=sport, dport=80, flags='S', seq=c, options=SYN_OPTIONS),
               to_client / TCP(sport=80, dport=sport, flags='SA', seq=s, ack=c + 1, options=SYN_OPTIONS),
               to_server / TCP(sport=sport, dport=80, flags='A', seq=c + 1, ack=s + 1)]
    base = c + 1
    first, second = request[:20], request[20:]
    overlap = b'/bbbb.html'  # conflicts with '/aaaa.html' at bytes 4-13: first-wins and last-wins reassembly differ
    packets += [to_server / TCP(sport=sport, dport=80, flags='PA', seq=base + 20, ack=s + 1) / second,  # out of order: second half first
                to_server / TCP(sport=sport, dport=80, flags='PA', seq=base, ack=s + 1) / first,
                to_server / TCP(sport=sport, dport=80, flags='PA', seq=base + 4, ack=s + 1) / overlap,  # overlapping, different bytes
                to_server / TCP(sport=sport, dport=80, flags='PA', seq=base, ack=s + 1) / first]  # retransmission
    response = http_response(b'reassembled\n')
    packets += [to_client / TCP(sport=80, dport=sport, flags='PA', seq=s + 1, ack=base + len(request)) / response,
                to_server / TCP(sport=sport, dport=80, flags='FA', seq=base + len(request), ack=s + 1 + len(response)),
                to_client / TCP(sport=80, dport=sport, flags='FA', seq=s + 1 + len(response), ack=base + len(request) + 1),
                to_server / TCP(sport=sport, dport=80, flags='A', seq=base + len(request) + 1, ack=s + 2 + len(response))]
    return packets


def rst_injection():
    session = tcp_exchange_options(CLIENT, SERVER, 50081, 80, [(True, http_get('test-files.example', '/stream')), (False, b'HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n'),
                                                       (False, b'first half, '), (False, b'second half\n')])
    server_seq_after_headers = session[4][TCP].seq + len(session[4][TCP].payload)
    injected = (eth(ATTACKER_MAC, CLIENT_MAC) / IP(src=SERVER, dst=CLIENT, ttl=37, id=0x1337)
                / TCP(sport=80, dport=50081, flags='R', seq=server_seq_after_headers + 3))  # in window, not exact; TTL 37 vs 64
    return session[:5] + [injected] + session[5:]


def amplification():
    query = DNS(id=0x0A11, rd=1, qd=DNSQR(qname='test-files.example', qtype=255))
    records = [DNSRR(rrname='test-files.example', type='TXT', ttl=3600, rdata=[f'v=amplification-{i:02} ' + 'x' * 200]) for i in range(15)]
    answer = DNS(id=0x0A11, qr=1, rd=1, ra=1, qd=DNSQR(qname='test-files.example', qtype=255), an=records)
    packets = []
    for number in range(3):
        packets.append(eth(ATTACKER_MAC, ROUTER_MAC) / IP(src=VICTIM, dst=RESOLVER) / UDP(sport=53000 + number, dport=53) / query)  # spoofed source
        packets.append(eth(ROUTER_MAC, CLIENT_MAC) / IP(src=RESOLVER, dst=VICTIM, flags='DF') / UDP(sport=53, dport=53000 + number) / answer)
    monlist_request = bytes([0x17, 0x00, 0x03, 0x2A]) + bytes(4) + bytes(40)  # mode 7, implementation XNTPD, REQ_MON_GETLIST_1
    entries = b''.join(struct.pack('>IIIIIIIBBH', 60, 120, 0, 10 + i, 0, (198 << 24) | (51 << 16) | (100 << 8) | i, 0, 3, 4, 123) + bytes(40) for i in range(6))
    monlist_response = bytes([0x97, 0x00, 0x03, 0x2A]) + struct.pack('>HH', 6, 72) + entries
    packets.append(eth(ATTACKER_MAC, ROUTER_MAC) / IP(src=VICTIM, dst=NTP_SERVER) / UDP(sport=123, dport=123) / Raw(monlist_request))
    for _ in range(4):
        packets.append(eth(ROUTER_MAC, CLIENT_MAC) / IP(src=NTP_SERVER, dst=VICTIM) / UDP(sport=123, dport=123) / Raw(monlist_response))
    return packets


def testmyids():
    return tcp_exchange_options(CLIENT, SERVER, 50082, 80, [(True, http_get('testmynids.example', '/')),
                                                    (False, http_response(b'uid=0(root) gid=0(root) groups=0(root)\n', ['Content-Type: text/html']))])


def eicar_http():
    chunked = f'{len(EICAR[:30]):x}\r\n'.encode() + EICAR[:30] + b'\r\n' + f'{len(EICAR[30:]):x}\r\n'.encode() + EICAR[30:] + b'\r\n0\r\n\r\n'
    sessions = [
        (50083, '/eicar.com', http_response(EICAR, ['Content-Type: application/octet-stream'])),
        (50084, '/eicar.com.gz', http_response(gzip.compress(EICAR, mtime=0), ['Content-Type: application/octet-stream', 'Content-Encoding: gzip'])),
        (50085, '/eicar-chunked.com', http_response(chunked, ['Content-Type: application/octet-stream', 'Transfer-Encoding: chunked'])),
    ]
    packets = []
    for port, path, response in sessions:
        packets += tcp_exchange_options(CLIENT, SERVER, port, 80, [(True, http_get('test-files.example', path)), (False, response)])
    return packets


# --- encapsulation

INNER = Ether(src='02:00:00:00:10:01', dst='02:00:00:00:10:02') / IP(src='10.0.0.1', dst='10.0.0.2') / ICMP(id=1, seq=1) / b'inner payload'
UNDERLAY = eth(CLIENT_MAC, SERVER_MAC) / IP(src='192.0.2.11', dst='192.0.2.12')
ESP_KEY, ESP_AUTH = hashlib.sha256(b'test-files esp enc').digest()[:16], hashlib.sha256(b'test-files esp auth').digest()[:20]
ESP_SPI = 0x13062401


def esp_packet(sequence, inner_ip):
    """RFC 4303 ESP tunnel mode, AES-128-CBC + HMAC-SHA1-96; IV derived from the sequence number for reproducibility."""
    payload = bytes(inner_ip)
    pad = -(len(payload) + 2) % 16
    plaintext = payload + bytes(range(1, pad + 1)) + bytes([pad, 4])  # next header 4: IPv4
    iv = hashlib.sha256(b'iv' + struct.pack('>I', sequence)).digest()[:16]
    encryptor = Cipher(algorithms.AES(ESP_KEY), modes.CBC(iv)).encryptor()
    body = struct.pack('>II', ESP_SPI, sequence) + iv + encryptor.update(plaintext) + encryptor.finalize()
    return body + hmac.new(ESP_AUTH, body, hashlib.sha1).digest()[:12]


def encapsulations():
    inner_ip = INNER[IP]
    return {
        'vxlan.pcap': [UNDERLAY / UDP(sport=49152, dport=4789) / VXLAN(vni=4242, flags=0x08) / INNER],
        'geneve.pcap': [UNDERLAY / UDP(sport=49153, dport=6081) / GENEVE(vni=4243, proto=0x6558) / INNER],
        'gre.pcap': [UNDERLAY / GRE(proto=0x0800) / inner_ip, UNDERLAY / GRE(proto=0x6558, key_present=1, key=7) / INNER],
        'mpls.pcap': [Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x8847) / MPLS(label=1001, s=0, ttl=64) / MPLS(label=2002, s=1, ttl=64) / inner_ip],
        'pppoe.pcap': [
            Ether(src=CLIENT_MAC, dst='ff:ff:ff:ff:ff:ff') / PPPoED(code=0x09) / PPPoED_Tags(tag_list=[PPPoETag(tag_type=0x0101, tag_value=b'')]),
            Ether(src=SERVER_MAC, dst=CLIENT_MAC) / PPPoED(code=0x07) / PPPoED_Tags(tag_list=[PPPoETag(tag_type=0x0102, tag_value=b'test-files-ac'),
                                                                                             PPPoETag(tag_type=0x0101, tag_value=b'')]),
            Ether(src=CLIENT_MAC, dst=SERVER_MAC) / PPPoED(code=0x19) / PPPoED_Tags(tag_list=[PPPoETag(tag_type=0x0101, tag_value=b'')]),
            Ether(src=SERVER_MAC, dst=CLIENT_MAC) / PPPoED(code=0x65, sessionid=0x0042) / PPPoED_Tags(tag_list=[PPPoETag(tag_type=0x0101, tag_value=b'')]),
            Ether(src=CLIENT_MAC, dst=SERVER_MAC) / PPPoE(sessionid=0x0042) / PPP(proto=0x0021) / inner_ip],
        'ipsec_esp_tunnel.pcap': [
            eth(CLIENT_MAC, SERVER_MAC) / IP(src='192.0.2.11', dst='192.0.2.12', proto=50) / Raw(esp_packet(n, inner_ip)) for n in (1, 2)],
    }


def describe(path, options=()):
    env = tshark_env()
    run = lambda *args: subprocess.run(['tshark', '-n', '-r', str(path), *options, *args], capture_output=True, text=True, check=True, env=env).stdout  # noqa: E731
    names = [line for line in run('-T', 'fields', '-e', '_ws.col.protocol').splitlines() if line]
    expert = [' '.join(line.split()) for line in run('-q', '-z', 'expert,warn').splitlines() if line.split()[:1] and line.split()[0].isdigit()]
    http = [line for line in run('-Y', 'http', '-T', 'fields', '-e', 'http.request.uri', '-e', 'http.response.code').splitlines() if line.strip()]
    return {'protocols': {name: names.count(name) for name in sorted(set(names))}, 'expert warnings and errors': expert,
            'http uri / status': [' '.join(line.split()) for line in http]}


if __name__ == '__main__':
    save(attack_dir, 'arp_spoofing_gateway.pcap', arp_spoofing())
    save(attack_dir, 'icmp_tunnel.pcap', icmp_tunnel())
    save(attack_dir, 'http_beacon_60s_jitter.pcap', beacon(), timed=True)
    save(attack_dir, 'dga_nxdomain_lookups.pcap', dga(), gap=0.2)
    save(attack_dir, 'tcp_overlap_out_of_order_retransmission.pcap', tcp_evasion())
    save(attack_dir, 'tcp_rst_injection.pcap', rst_injection())
    save(attack_dir, 'dns_any_ntp_monlist_amplification.pcap', amplification())
    save(attack_dir, 'testmyids_uid0_response.pcap', testmyids())
    save(attack_dir, 'eicar_http_plain_gzip_chunked.pcap', eicar_http())
    for name, packets in encapsulations().items():
        save(encapsulation_dir, name, packets)
    version = tshark_version()
    if version:
        esp = ['-o', 'esp.enable_encryption_decode:TRUE', '-o', 'esp.enable_authentication_check:TRUE', '-o',
               f'uat:esp_sa:"IPv4","192.0.2.11","192.0.2.12","{ESP_SPI:#010x}","AES-CBC [RFC3602]","0x{ESP_KEY.hex()}","HMAC-SHA-1-96 [RFC2404]","0x{ESP_AUTH.hex()}"']
        results = {attack_dir: {}, encapsulation_dir: {'ipsec_esp_tunnel.pcap keys': {'spi': f'{ESP_SPI:#010x}', 'encryption': 'AES-CBC-128', 'key': ESP_KEY.hex(),
                                                                                       'authentication': 'HMAC-SHA1-96', 'auth key': ESP_AUTH.hex()}}}
        for path, directory in written.items():
            entry = {version: describe(path)}
            if path.name == 'tcp_overlap_out_of_order_retransmission.pcap':
                entry[f'{version} with tcp.reassemble_out_of_order'] = describe(path, ['-o', 'tcp.reassemble_out_of_order:TRUE'])
            if path.name == 'ipsec_esp_tunnel.pcap':
                entry[f'{version} with esp_sa'] = describe(path, esp)
            results[directory][path.name] = entry
        for directory, entries in results.items():
            (directory / 'expected.json').write_text(json.dumps(entries, indent=1, sort_keys=True) + '\n')
            for name, entry in entries.items():
                print(name, json.dumps(entry)[:400])
