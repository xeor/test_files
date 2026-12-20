# Shared by the scapy capture generators: addresses (RFC 5737/3849), fixed start time, pcap writer, scripted TCP exchange.
import os
import struct
import shutil
import subprocess
import tempfile
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

pcap_dir = Path(__file__).resolve().parent.parent / 'pcap'
CLIENT, SERVER, ROUTER, ATTACKER = '192.0.2.10', '198.51.100.20', '192.0.2.1', '203.0.113.66'
CLIENT_MAC, SERVER_MAC, ROUTER_MAC, ATTACKER_MAC = '02:00:00:00:00:10', '02:00:00:00:00:20', '02:00:00:00:00:01', '02:00:00:00:00:66'
CLIENT6, ROUTER6_LL, CLIENT6_LL = '2001:db8::10', 'fe80::1', 'fe80::10'
BROADCAST = 'ff:ff:ff:ff:ff:ff'
START = 1372075200.0


def write(name, packets, gap=0.001):
    for index, packet in enumerate(packets):
        packet.time = START + index * gap
    wrpcap(str(pcap_dir / name), packets)


SYN_OPTIONS = [('MSS', 1460), ('NOP', None), ('WScale', 7), ('SAckOK', b'')]


def tcp_exchange(client, server, sport, dport, payloads, client_mac=CLIENT_MAC, server_mac=SERVER_MAC, mss=None, syn_options=False):
    """Handshake (SYN/SYN-ACK with SYN_OPTIONS if syn_options), then each (from_client, bytes) as one segment (or mss-sized segments), then FIN."""
    c_seq, s_seq = 1000, 5000
    to_server = Ether(src=client_mac, dst=server_mac) / IP(src=client, dst=server)
    to_client = Ether(src=server_mac, dst=client_mac) / IP(src=server, dst=client)
    options = SYN_OPTIONS if syn_options else []
    packets = [to_server / TCP(sport=sport, dport=dport, flags='S', seq=c_seq, options=options),
               to_client / TCP(sport=dport, dport=sport, flags='SA', seq=s_seq, ack=c_seq + 1, options=options)]
    c_seq, s_seq = c_seq + 1, s_seq + 1
    packets.append(to_server / TCP(sport=sport, dport=dport, flags='A', seq=c_seq, ack=s_seq))
    if mss:
        payloads = [(from_client, data[i:i + mss]) for from_client, data in payloads for i in range(0, len(data), mss)]
    for from_client, data in payloads:
        if from_client:
            packets.append(to_server / TCP(sport=sport, dport=dport, flags='PA', seq=c_seq, ack=s_seq) / data)
            c_seq += len(data)
        else:
            packets.append(to_client / TCP(sport=dport, dport=sport, flags='PA', seq=s_seq, ack=c_seq) / data)
            s_seq += len(data)
    packets += [to_server / TCP(sport=sport, dport=dport, flags='FA', seq=c_seq, ack=s_seq),
                to_client / TCP(sport=dport, dport=sport, flags='FA', seq=s_seq, ack=c_seq + 1),
                to_server / TCP(sport=sport, dport=dport, flags='A', seq=c_seq + 1, ack=s_seq + 1)]
    return packets


def tshark_env():
    """Environment for capinfos/tshark: an empty config dir and UTC, so the user's preferences and zone cannot change results."""
    return os.environ | {'WIRESHARK_CONFIG_DIR': tempfile.mkdtemp(), 'TZ': 'UTC'}


def tshark_version():
    """First line of `tshark -v`, or None when Wireshark is not installed."""
    if not (shutil.which('tshark') and shutil.which('capinfos')):
        return None
    return subprocess.run(['tshark', '-v'], capture_output=True, text=True, check=True, env=tshark_env()).stdout.splitlines()[0]


def pcap(records, linktype=1, nano=False, big=False, snaplen=262144):
    """Classic pcap bytes from (nanoseconds, frame) records."""
    order = '>' if big else '<'
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    data = struct.pack(order + 'IHHiIII', magic, 2, 4, 0, 0, snaplen, linktype)
    for ns, frame in records:
        seconds, rest = divmod(ns, 1_000_000_000)
        fraction = rest if nano else rest // 1000
        captured = frame[:snaplen]
        data += struct.pack(order + 'IIII', seconds, fraction, len(captured), len(frame)) + captured
    return data
