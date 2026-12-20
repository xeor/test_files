#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy"]
# ///
# Capture file formats in pcap/format/, the packets of pcap/arp_dns_icmp_http_tls.pcapng in other containers, by hand with struct:
# pcap usec/nsec x little/big-endian, snaplen 64 (cut packets), truncated mid-record, .pcap.gz; pcapng big-endian, pcapng with
# two interfaces (Ethernet usec, raw IPv4 nsec), comments, Name Resolution, Interface Statistics, Simple Packet Block and a
# Decryption Secrets Block carrying tls_keylog.txt (tshark decrypts the TLS session without -o); link types SLL, SLL2,
# raw IP, null (BSD loopback), radiotap (802.11 beacon); snoop (RFC 1761), ERF (Ethernet).
# capinfos/tshark results in expected.json when Wireshark is installed.
import gzip
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from scapy.all import RadioTap, rdpcap
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt

pcap_dir = Path(__file__).resolve().parent.parent / 'pcap'
out = pcap_dir / 'format'
SOURCE = pcap_dir / 'arp_dns_icmp_http_tls.pcapng'
KEYLOG = (pcap_dir / 'tls_keylog.txt').read_bytes()
LINKTYPE = {'ethernet': 1, 'null': 0, 'raw': 101, 'sll': 113, 'radiotap': 127, 'sll2': 276}
written = {}

packets = [(int(p.time * 1_000_000_000), bytes(p)) for p in rdpcap(str(SOURCE))]
ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_ARP = 0x0800, 0x86DD, 0x0806


def write(name, data, what):
    (out / name).write_bytes(data)
    written[name] = what


# pcap


def pcap(records, linktype=LINKTYPE['ethernet'], nano=False, big=False, snaplen=262144):
    order = '>' if big else '<'
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    data = struct.pack(order + 'IHHiIII', magic, 2, 4, 0, 0, snaplen, linktype)
    for ns, frame in records:
        seconds, rest = divmod(ns, 1_000_000_000)
        fraction = rest if nano else rest // 1000
        captured = frame[:snaplen]
        data += struct.pack(order + 'IIII', seconds, fraction, len(captured), len(frame)) + captured
    return data


def ip_payload(frame):
    """Ethernet frame -> (ethertype, payload) for IP and ARP frames."""
    ethertype = struct.unpack('>H', frame[12:14])[0]
    return ethertype, frame[14:]


def relink(kind):
    records = []
    for ns, frame in packets:
        ethertype, payload = ip_payload(frame)
        if kind == 'raw':
            if ethertype != ETHERTYPE_IPV4:
                continue
            records.append((ns, payload))
        elif kind == 'null':
            if ethertype not in (ETHERTYPE_IPV4, ETHERTYPE_IPV6):
                continue
            records.append((ns, struct.pack('<I', 2 if ethertype == ETHERTYPE_IPV4 else 30) + payload))  # AF_INET, macOS AF_INET6
        elif kind == 'sll':
            records.append((ns, struct.pack('>HHH', 0, 1, 6) + frame[6:12] + b'\0\0' + struct.pack('>H', ethertype) + payload))
        elif kind == 'sll2':
            records.append((ns, struct.pack('>HHIHBB', ethertype, 0, 2, 1, 0, 6) + frame[6:12] + b'\0\0' + payload))
    return records


def beacon():
    frame = (RadioTap(present='Flags+Rate+Channel+dBm_AntSignal', Flags=0, Rate=2, ChannelFrequency=2437, ChannelFlags='CCK+2GHz', dBm_AntSignal=-42)
             / Dot11(type=0, subtype=8, addr1='ff:ff:ff:ff:ff:ff', addr2='02:00:00:00:00:01', addr3='02:00:00:00:00:01')
             / Dot11Beacon(timestamp=0, beacon_interval=100, cap='ESS+privacy')
             / Dot11Elt(ID='SSID', info=b'test-files') / Dot11Elt(ID='Rates', info=b'\x82\x84\x8b\x96') / Dot11Elt(ID='DSset', info=b'\x06'))
    return bytes(frame)


# pcapng


def option(code, value, order='<'):
    return struct.pack(order + 'HH', code, len(value)) + value + b'\0' * (-len(value) % 4)


def options(*items, order='<'):
    return b''.join(items) + (option(0, b'', order) if items else b'')


def block(block_type, body, order='<'):
    body += b'\0' * (-len(body) % 4)
    length = 12 + len(body)
    return struct.pack(order + 'II', block_type, length) + body + struct.pack(order + 'I', length)


def shb(comment=None, order='<'):
    opts = options(*([option(1, comment.encode(), order)] if comment else []), option(4, b'test-files capture_formats.py', order), order=order)
    return block(0x0A0D0D0A, struct.pack(order + 'IHHq', 0x1A2B3C4D, 1, 0, -1) + opts, order)


def idb(linktype, name, description, nano):
    return block(1, struct.pack('<HHI', linktype, 0, 0) + options(option(2, name.encode()), option(3, description.encode()),
                                                              option(9, bytes([9 if nano else 6]))))


def epb(interface, ns, frame, nano, comment=None, flags=None):
    stamp = ns if nano else ns // 1000
    opts = []
    if comment:
        opts.append(option(1, comment.encode()))
    if flags is not None:
        opts.append(option(2, struct.pack('<I', flags)))
    return block(6, struct.pack('<IIIII', interface, stamp >> 32, stamp & 0xFFFFFFFF, len(frame), len(frame)) + frame + b'\0' * (-len(frame) % 4)
                 + options(*opts))


def pcapng_rich():
    raw = relink('raw')
    data = shb('pcapng with two interfaces, comments, name resolution, statistics, a Simple Packet Block and TLS secrets')
    data += idb(LINKTYPE['ethernet'], 'eth0', 'Ethernet, microsecond timestamps', nano=False)
    data += idb(LINKTYPE['raw'], 'tun0', 'raw IPv4, nanosecond timestamps', nano=True)
    data += block(0x0000000A, struct.pack('<II', 0x544C534B, len(KEYLOG)) + KEYLOG)  # Decryption Secrets Block, TLS key log
    data += block(4, name_resolution())
    for number, (ns, frame) in enumerate(packets):
        comment = 'first packet' if number == 0 else ('last packet' if number == len(packets) - 1 else None)
        data += epb(0, ns, frame, nano=False, comment=comment, flags=1 if number % 2 == 0 else 2)  # direction inbound / outbound
    for ns, frame in raw[:4]:
        data += epb(1, ns, frame, nano=True)
    data += block(3, struct.pack('<I', len(packets[0][1])) + packets[0][1])  # Simple Packet Block (interface 0)
    first, last = packets[0][0] // 1000, packets[-1][0] // 1000
    data += block(5, struct.pack('<III', 0, last >> 32, last & 0xFFFFFFFF)
                  + options(option(2, struct.pack('<II', first >> 32, first & 0xFFFFFFFF)), option(3, struct.pack('<II', last >> 32, last & 0xFFFFFFFF)),
                            option(4, struct.pack('<Q', len(packets) + 1)), option(5, struct.pack('<Q', 0))))
    return data


def name_resolution():
    records = b''
    for address, name in ((bytes([192, 0, 2, 10]), b'www.test-files.example'), (bytes([192, 0, 2, 53]), b'ns.test-files.example')):
        value = address + name + b'\0'
        records += struct.pack('<HH', 1, len(value)) + value + b'\0' * (-len(value) % 4)
    return records + struct.pack('<HH', 0, 0) + options(option(2, b'resolver.test-files.example'))


def pcapng_big_endian():
    data = shb('big-endian section', order='>')
    data += block(1, struct.pack('>HHI', LINKTYPE['ethernet'], 0, 0) + struct.pack('>HH', 0, 0), '>')
    for ns, frame in packets[:6]:
        stamp = ns // 1000
        data += block(6, struct.pack('>IIIII', 0, stamp >> 32, stamp & 0xFFFFFFFF, len(frame), len(frame)) + frame, '>')
    return data


# snoop (RFC 1761) and ERF


def snoop(records):
    data = b'snoop\0\0\0' + struct.pack('>II', 2, 4)  # version 2, datalink 4 = Ethernet
    for ns, frame in records:
        seconds, rest = divmod(ns, 1_000_000_000)
        padding = -len(frame) % 4
        data += struct.pack('>IIIIII', len(frame), len(frame), 24 + len(frame) + padding, 0, seconds, rest // 1000) + frame + b'\0' * padding
    return data


def erf(records):
    data = b''
    for ns, frame in records:
        seconds, rest = divmod(ns, 1_000_000_000)
        timestamp = seconds << 32 | (rest << 32) // 1_000_000_000
        body = b'\0\0' + frame  # 2 bytes Ethernet offset/pad
        data += struct.pack('<Q', timestamp) + struct.pack('>BBHHH', 2, 0x04, 16 + len(body), 0, len(frame)) + body  # type 2 ETH, flag varlen
    return data


def build():
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    write('usec_little_endian.pcap', pcap(packets), 'classic pcap, magic a1b2c3d4, microseconds, little-endian (reference)')
    write('nsec_little_endian.pcap', pcap(packets, nano=True), 'magic a1b23c4d: nanosecond timestamps')
    write('usec_big_endian.pcap', pcap(packets, big=True), 'magic stored big-endian (d4c3b2a1 when read little-endian)')
    write('nsec_big_endian.pcap', pcap(packets, nano=True, big=True), 'nanoseconds, big-endian')
    write('snaplen_64.pcap', pcap(packets, snaplen=64), 'snaplen 64: caplen < len for every larger packet')
    whole = pcap(packets)
    write('truncated_mid_record.pcap', whole[:len(whole) - 37], 'last record cut 37 bytes short')
    write('usec_little_endian.pcap.gz', gzip.compress(whole, mtime=0), 'the reference pcap gzip-compressed')
    write('pcapng_rich.pcapng', pcapng_rich(), 'SHB comment, IDB eth0 (usec) and tun0 raw IPv4 (nsec), DSB with tls_keylog.txt, NRB, EPB comments and flags, SPB, ISB')
    write('pcapng_big_endian.pcapng', pcapng_big_endian(), 'pcapng section written big-endian (byte-order magic 1a2b3c4d)')
    for kind, what in (('sll', 'Linux cooked v1 (113)'), ('sll2', 'Linux cooked v2 (276)'), ('raw', 'raw IPv4 (101), IPv4 packets only'),
                       ('null', 'BSD loopback null (0), 4-byte AF header; IP packets only')):
        write(f'linktype_{kind}.pcap', pcap(relink(kind), LINKTYPE[kind]), what)
    write('linktype_radiotap_beacon.pcap', pcap([(packets[0][0], beacon())], LINKTYPE['radiotap']), 'radiotap (127) + 802.11 beacon, SSID test-files, channel 6')
    write('snoop.snoop', snoop(packets), 'Sun snoop v2 (RFC 1761), Ethernet')
    write('ethernet.erf', erf(packets), 'Endace ERF type 2 (Ethernet), 64-bit fixed-point timestamps')


def describe(path):
    env = os.environ | {'WIRESHARK_CONFIG_DIR': tempfile.mkdtemp(), 'TZ': 'UTC'}  # the user's preferences and zone must not change the results
    info = subprocess.run(['capinfos', '-M', '-T', '-r', '-t', '-E', '-c', '-a', str(path)], capture_output=True, text=True, env=env)
    fields = info.stdout.strip().split('\t')
    result = {'capinfos': {'type': fields[1], 'encapsulation': fields[2], 'packets': fields[3], 'first': fields[4]} if len(fields) >= 5 and info.returncode == 0
              else {'exit': info.returncode, 'error': first_error(info.stderr)}}
    frames = subprocess.run(['tshark', '-n', '-r', str(path), '-T', 'fields', '-e', '_ws.col.protocol'], capture_output=True, text=True, env=env)
    protocols = [line for line in frames.stdout.splitlines() if line]
    result['tshark protocols'] = {name: protocols.count(name) for name in sorted(set(protocols))}
    if frames.returncode:
        result['tshark error'] = first_error(frames.stderr)
    return result


def first_error(stderr):
    lines = [line.strip() for line in stderr.splitlines() if line.strip() and not line.startswith((' ', '('))]
    return lines[0].replace(str(out) + '/', '') if lines else stderr.strip()


if __name__ == '__main__':
    build()
    expected = {name: {'what': what} for name, what in written.items()}
    if shutil.which('capinfos') and shutil.which('tshark'):
        version = subprocess.run(['tshark', '-v'], capture_output=True, text=True).stdout.splitlines()[0]
        for name in written:
            expected[name][version] = describe(out / name)
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print(json.dumps(expected, indent=1))
