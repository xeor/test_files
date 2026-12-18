#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy"]
# ///
# Synthetic captures of plain protocols: DHCP, IPv6 (NDP, DHCPv6, extension headers), 802.1Q/QinQ, mDNS/LLMNR/NBNS,
# NetFlow v5/v9 and IPFIX, malformed packets, HTTP request smuggling.
import struct
from pathlib import Path

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dhcp6 import (DHCP6_Advertise, DHCP6_Solicit, DHCP6OptClientId, DHCP6OptElapsedTime, DHCP6OptIA_NA,
                                DHCP6OptIAAddress, DHCP6OptServerId, DUID_LL)
from scapy.layers.dns import DNS, DNSQR, DNSRR, DNSRRSRV
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (ICMPv6EchoReply, ICMPv6EchoRequest, ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6ND_RA, ICMPv6ND_RS,
                                ICMPv6NDOptPrefixInfo, ICMPv6NDOptSrcLLAddr, IPv6, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop,
                                IPv6ExtHdrRouting, RouterAlert)
from scapy.layers.l2 import Dot1AD, Dot1Q, Ether
from scapy.layers.llmnr import LLMNRQuery, LLMNRResponse
from scapy.layers.netbios import NBNS_ADD_ENTRY, NBNSHeader, NBNSQueryRequest, NBNSQueryResponse
from scapy.layers.netflow import NetflowHeader, NetflowHeaderV5, NetflowRecordV5
from scapy.packet import Raw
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


def tcp_exchange(client, server, sport, dport, payloads, client_mac=CLIENT_MAC, server_mac=SERVER_MAC):
    """Handshake, then each (from_client, bytes) as one segment, then FIN."""
    c_seq, s_seq = 1000, 5000
    to_server = Ether(src=client_mac, dst=server_mac) / IP(src=client, dst=server)
    to_client = Ether(src=server_mac, dst=client_mac) / IP(src=server, dst=client)
    packets = [to_server / TCP(sport=sport, dport=dport, flags='S', seq=c_seq),
               to_client / TCP(sport=dport, dport=sport, flags='SA', seq=s_seq, ack=c_seq + 1)]
    c_seq, s_seq = c_seq + 1, s_seq + 1
    packets.append(to_server / TCP(sport=sport, dport=dport, flags='A', seq=c_seq, ack=s_seq))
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


# --- DHCP: DORA, then a rogue server offering itself as gateway and DNS
xid, chaddr = 0x13062400, bytes.fromhex('020000000010')
bootp_request = BOOTP(op=1, xid=xid, chaddr=chaddr, flags=0x8000)
broadcast = Ether(src=CLIENT_MAC, dst=BROADCAST) / IP(src='0.0.0.0', dst='255.255.255.255') / UDP(sport=68, dport=67)
from_router = Ether(src=ROUTER_MAC, dst=BROADCAST) / IP(src=ROUTER, dst='255.255.255.255') / UDP(sport=67, dport=68)
from_rogue = Ether(src=ATTACKER_MAC, dst=BROADCAST) / IP(src='192.0.2.66', dst='255.255.255.255') / UDP(sport=67, dport=68)
lease = [('subnet_mask', '255.255.255.0'), ('lease_time', 86400), ('domain', b'test-files.example'), ('hostname', b'client-10')]
write('dhcp_dora_and_rogue_offer.pcap', [
    broadcast / bootp_request / DHCP(options=[('message-type', 'discover'), ('hostname', b'client-10'),
                                             ('param_req_list', [1, 3, 6, 15, 119, 252]), 'end']),
    from_router / BOOTP(op=2, xid=xid, yiaddr=CLIENT, siaddr=ROUTER, chaddr=chaddr, flags=0x8000)
    / DHCP(options=[('message-type', 'offer'), ('server_id', ROUTER), ('router', ROUTER), ('name_server', ROUTER), *lease, 'end']),
    from_rogue / BOOTP(op=2, xid=xid, yiaddr='192.0.2.200', siaddr='192.0.2.66', chaddr=chaddr, flags=0x8000)
    / DHCP(options=[('message-type', 'offer'), ('server_id', '192.0.2.66'), ('router', '192.0.2.66'), ('name_server', '192.0.2.66'),
                    ('subnet_mask', '255.255.255.0'), ('lease_time', 300), (252, b'http://192.0.2.66/wpad.dat'), 'end']),
    broadcast / bootp_request / DHCP(options=[('message-type', 'request'), ('server_id', ROUTER), ('requested_addr', CLIENT),
                                             ('hostname', b'client-10'), 'end']),
    from_router / BOOTP(op=2, xid=xid, yiaddr=CLIENT, siaddr=ROUTER, chaddr=chaddr, flags=0x8000)
    / DHCP(options=[('message-type', 'ack'), ('server_id', ROUTER), ('router', ROUTER), ('name_server', ROUTER), *lease, 'end']),
])

# --- IPv6: router discovery (SLAAC), neighbour discovery, DHCPv6, echo, extension headers
duid = DUID_LL(lladdr=CLIENT_MAC)
FRAGMENTED_ECHO = bytes(IPv6(src=CLIENT6, dst='2001:db8::20') / ICMPv6EchoRequest(id=4, seq=1, data=b'A' * 48))[40:]  # checksum over the pseudo-header
mac6 = Ether(src=CLIENT_MAC, dst='33:33:00:00:00:02')
write('ipv6_ndp_slaac_dhcpv6_extension_headers.pcap', [
    mac6 / IPv6(src=CLIENT6_LL, dst='ff02::2', hlim=255) / ICMPv6ND_RS() / ICMPv6NDOptSrcLLAddr(lladdr=CLIENT_MAC),
    Ether(src=ROUTER_MAC, dst='33:33:00:00:00:01') / IPv6(src=ROUTER6_LL, dst='ff02::1', hlim=255)
    / ICMPv6ND_RA(M=1, O=1, routerlifetime=1800) / ICMPv6NDOptSrcLLAddr(lladdr=ROUTER_MAC)
    / ICMPv6NDOptPrefixInfo(prefix='2001:db8::', prefixlen=64, L=1, A=1, validlifetime=86400, preferredlifetime=14400),
    Ether(src=CLIENT_MAC, dst='33:33:ff:00:00:01') / IPv6(src=CLIENT6_LL, dst='ff02::1:ff00:1', hlim=255)
    / ICMPv6ND_NS(tgt=ROUTER6_LL) / ICMPv6NDOptSrcLLAddr(lladdr=CLIENT_MAC),
    Ether(src=ROUTER_MAC, dst=CLIENT_MAC) / IPv6(src=ROUTER6_LL, dst=CLIENT6_LL, hlim=255) / ICMPv6ND_NA(tgt=ROUTER6_LL, R=1, S=1, O=1),
    Ether(src=CLIENT_MAC, dst='33:33:00:01:00:02') / IPv6(src=CLIENT6_LL, dst='ff02::1:2') / UDP(sport=546, dport=547)
    / DHCP6_Solicit(trid=0x130624) / DHCP6OptClientId(duid=duid) / DHCP6OptElapsedTime() / DHCP6OptIA_NA(iaid=1),
    Ether(src=ROUTER_MAC, dst=CLIENT_MAC) / IPv6(src=ROUTER6_LL, dst=CLIENT6_LL) / UDP(sport=547, dport=546)
    / DHCP6_Advertise(trid=0x130624) / DHCP6OptClientId(duid=duid) / DHCP6OptServerId(duid=DUID_LL(lladdr=ROUTER_MAC))
    / DHCP6OptIA_NA(iaid=1, ianaopts=[DHCP6OptIAAddress(addr='2001:db8::10', preflft=14400, validlft=86400)]),
    Ether(src=CLIENT_MAC, dst=ROUTER_MAC) / IPv6(src=CLIENT6, dst='2001:db8::20') / ICMPv6EchoRequest(id=1, seq=1, data=b'test_files ping'),
    Ether(src=ROUTER_MAC, dst=CLIENT_MAC) / IPv6(src='2001:db8::20', dst=CLIENT6) / ICMPv6EchoReply(id=1, seq=1, data=b'test_files ping'),
    Ether(src=CLIENT_MAC, dst=ROUTER_MAC) / IPv6(src=CLIENT6, dst='ff02::16') / IPv6ExtHdrHopByHop(options=[RouterAlert()])
    / ICMPv6EchoRequest(id=2, seq=1),
    Ether(src=CLIENT_MAC, dst=ROUTER_MAC) / IPv6(src=CLIENT6, dst='2001:db8::20') / IPv6ExtHdrRouting(type=0, addresses=['2001:db8::99'])
    / ICMPv6EchoRequest(id=3, seq=1, data=b'deprecated type 0 routing header'),
    Ether(src=CLIENT_MAC, dst=ROUTER_MAC) / IPv6(src=CLIENT6, dst='2001:db8::20') / IPv6ExtHdrFragment(id=0x1306, offset=0, m=1, nh=58)
    / Raw(FRAGMENTED_ECHO[:32]),
    Ether(src=CLIENT_MAC, dst=ROUTER_MAC) / IPv6(src=CLIENT6, dst='2001:db8::20') / IPv6ExtHdrFragment(id=0x1306, offset=4, m=0, nh=58)
    / Raw(FRAGMENTED_ECHO[32:]),
])

# --- VLAN: 802.1Q (VLAN 10, priority 5), QinQ (802.1ad outer 100, inner 10), double tag with native VLAN 1 (VLAN hopping)
write('vlan_802.1q_qinq_double_tagging.pcap', [
    Ether(src=CLIENT_MAC, dst=SERVER_MAC) / Dot1Q(vlan=10, prio=5) / IP(src=CLIENT, dst=SERVER) / ICMP(id=1, seq=1),
    Ether(src=SERVER_MAC, dst=CLIENT_MAC) / Dot1Q(vlan=10, prio=5) / IP(src=SERVER, dst=CLIENT) / ICMP(type=0, id=1, seq=1),
    Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x88A8) / Dot1AD(vlan=100) / Dot1Q(vlan=10) / IP(src=CLIENT, dst=SERVER) / ICMP(id=2, seq=1),
    Ether(src=ATTACKER_MAC, dst=SERVER_MAC) / Dot1Q(vlan=1) / Dot1Q(vlan=20) / IP(src=ATTACKER, dst=SERVER) / ICMP(id=3, seq=1)
    / b'VLAN hopping: outer tag is the native VLAN',
])

# --- Local name resolution: mDNS/DNS-SD, LLMNR and NBNS, with a poisoned LLMNR/NBNS answer (Responder)
mdns = Ether(src=CLIENT_MAC, dst='01:00:5e:00:00:fb') / IP(src=CLIENT, dst='224.0.0.251', ttl=255) / UDP(sport=5353, dport=5353)
mdns_answer = Ether(src=SERVER_MAC, dst='01:00:5e:00:00:fb') / IP(src=SERVER, dst='224.0.0.251', ttl=255) / UDP(sport=5353, dport=5353)
write('mdns_llmnr_nbns_poisoning.pcap', [
    mdns / DNS(qd=DNSQR(qname='_http._tcp.local', qtype='PTR')),
    mdns_answer / DNS(qr=1, aa=1, qd=[], an=[DNSRR(rrname='_http._tcp.local', type='PTR', rdata='printer._http._tcp.local', ttl=4500)],
                      ar=[DNSRRSRV(rrname='printer._http._tcp.local', target='printer.local', port=80, ttl=120),
                          DNSRR(rrname='printer._http._tcp.local', type='TXT', rdata=[b'path=/', b'model=test_files'], ttl=4500),
                          DNSRR(rrname='printer.local', type='A', rdata=SERVER, ttl=120)]),
    Ether(src=CLIENT_MAC, dst='01:00:5e:00:00:fc') / IP(src=CLIENT, dst='224.0.0.252', ttl=1) / UDP(sport=50000, dport=5355)
    / LLMNRQuery(id=0x1306, qd=DNSQR(qname='fileserv', qtype='A')),
    Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) / IP(src='192.0.2.66', dst=CLIENT) / UDP(sport=5355, dport=50000)
    / LLMNRResponse(id=0x1306, qd=DNSQR(qname='fileserv', qtype='A'), an=DNSRR(rrname='fileserv', type='A', rdata='192.0.2.66', ttl=30)),
    Ether(src=CLIENT_MAC, dst=BROADCAST) / IP(src=CLIENT, dst='192.0.2.255') / UDP(sport=137, dport=137)
    / NBNSHeader(NAME_TRN_ID=0x1307, NM_FLAGS=0x11, QDCOUNT=1) / NBNSQueryRequest(QUESTION_NAME='WPAD'),
    Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) / IP(src='192.0.2.66', dst=CLIENT) / UDP(sport=137, dport=137)
    / NBNSHeader(NAME_TRN_ID=0x1307, RESPONSE=1, NM_FLAGS=0x50, ANCOUNT=1)
    / NBNSQueryResponse(RR_NAME='WPAD', TTL=165, ADDR_ENTRY=[NBNS_ADD_ENTRY(NB_ADDRESS='192.0.2.66')]),
])

# --- NetFlow v5, NetFlow v9 (template + data) and IPFIX (template + data) from an exporter to a collector
EXPORTER, COLLECTOR = '192.0.2.1', '192.0.2.250'
to_collector = Ether(src=ROUTER_MAC, dst=SERVER_MAC) / IP(src=EXPORTER, dst=COLLECTOR)
flows = [(CLIENT, SERVER, 49152, 443, 6, 12, 5400), (CLIENT, '192.0.2.53', 53000, 53, 17, 2, 150), (ATTACKER, SERVER, 40022, 22, 6, 1, 44)]
v5 = NetflowHeader(version=5) / NetflowHeaderV5(count=len(flows), sysUptime=3600000, unixSecs=int(START), flowSequence=1)
for src, dst, sport, dport, proto, packets, octets in flows:
    v5 /= NetflowRecordV5(src=src, dst=dst, srcport=sport, dstport=dport, prot=proto, dpkts=packets, dOctets=octets,
                          first=3599000, last=3600000, tcpFlags=0x1B if proto == 6 else 0)
# Template 256: IPV4_SRC_ADDR(8,4) IPV4_DST_ADDR(12,4) L4_SRC_PORT(7,2) L4_DST_PORT(11,2) PROTOCOL(4,1) IN_PKTS(2,4) IN_BYTES(1,4)
FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (2, 4), (1, 4)]


def flow_record(src, dst, sport, dport, proto, packets, octets):
    return struct.pack('>4s4sHHBII', *(bytes(map(int, a.split('.'))) for a in (src, dst)), sport, dport, proto, packets, octets)


def padded_set(set_id, body):
    body += b'\0' * (-(len(body) + 4) % 4)
    return struct.pack('>HH', set_id, 4 + len(body)) + body


template_body = struct.pack('>HH', 256, len(FIELDS)) + b''.join(struct.pack('>HH', *f) for f in FIELDS)
data_body = b''.join(flow_record(*flow) for flow in flows)
v9_sets = padded_set(0, template_body) + padded_set(256, data_body)
v9 = struct.pack('>HHIIII', 9, 1 + len(flows), 3600000, int(START), 1, 0) + v9_sets
ipfix_sets = padded_set(2, template_body) + padded_set(256, data_body)
ipfix = struct.pack('>HHIII', 10, 16 + len(ipfix_sets), int(START), 1, 0) + ipfix_sets
write('netflow_v5_v9_ipfix.pcap', [
    to_collector / UDP(sport=50001, dport=2055) / v5,
    to_collector / UDP(sport=50002, dport=2055) / Raw(v9),
    to_collector / UDP(sport=50003, dport=4739) / Raw(ipfix),
])

# --- Malformed packets: each one breaks a different rule
malformed = [
    Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER, chksum=0xDEAD) / ICMP(id=1, seq=1) / b'bad IPv4 checksum',
    Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER) / TCP(sport=1234, dport=80, flags='S', chksum=0xBEEF),
    Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER, len=1500) / UDP(sport=1234, dport=9) / b'IP total length larger than packet',
    Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER) / TCP(sport=1234, dport=80, dataofs=15, flags='S'),
    Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER) / UDP(sport=1234, dport=9, len=4) / b'UDP length below header size',
    Ether(src=ATTACKER_MAC, dst=SERVER_MAC) / IP(src=ATTACKER, dst=SERVER) / TCP(sport=1234, dport=80, flags='FSRPAUEC'),  # all flags (Xmas)
    Ether(src=ATTACKER_MAC, dst=SERVER_MAC) / IP(src=ATTACKER, dst=SERVER) / TCP(sport=1234, dport=80, flags=''),  # no flags (null scan)
    Ether(src=ATTACKER_MAC, dst=SERVER_MAC) / IP(src=SERVER, dst=SERVER) / TCP(sport=80, dport=80, flags='S'),  # LAND: source = destination
    # Teardrop: overlapping fragments
    Ether(src=ATTACKER_MAC, dst=SERVER_MAC) / IP(src=ATTACKER, dst=SERVER, id=0x1306, flags='MF', frag=0, proto=17) / Raw(b'\0' * 36),
    Ether(src=ATTACKER_MAC, dst=SERVER_MAC) / IP(src=ATTACKER, dst=SERVER, id=0x1306, flags=0, frag=3, proto=17) / Raw(b'\1' * 8),
    # DNS answer with a compression pointer to itself (loop)
    Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src='192.0.2.53', dst=CLIENT) / UDP(sport=53, dport=53001)
    / Raw(struct.pack('>HHHHHH', 0x1306, 0x8180, 1, 1, 0, 0) + b'\x04test\x07example\x00\x00\x01\x00\x01' + b'\xc0\x1d\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc6\x33\x64\x14'),
    # Ethernet frame claiming IPv4 with a 3-byte payload
    Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800) / Raw(b'\x45\x00\x00'),
]
write('malformed_packets.pcap', malformed)

# --- HTTP request smuggling: CL.TE, TE.CL and obfuscated Transfer-Encoding headers, each in its own connection
SMUGGLING = [
    b'POST / HTTP/1.1\r\nHost: test-files.example\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nSMUGGLED',
    b'POST / HTTP/1.1\r\nHost: test-files.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n'
    b'8\r\nSMUGGLED\r\n0\r\n\r\n',
    b'POST / HTTP/1.1\r\nHost: test-files.example\r\nContent-Length: 4\r\nTransfer-Encoding : chunked\r\n\r\n5c\r\n'
    b'GPOST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nx=1\r\n0\r\n\r\n',
    b'POST / HTTP/1.1\r\nHost: test-files.example\r\nContent-Length: 6\r\nTransfer-Encoding: xchunked\r\nTransfer-Encoding: chunked\r\n\r\n'
    b'0\r\n\r\nX',
]
packets = []
for index, request in enumerate(SMUGGLING):
    packets += tcp_exchange(ATTACKER, SERVER, 41000 + index, 80, [(True, request), (False, b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')],
                            client_mac=ATTACKER_MAC)
write('http_request_smuggling.pcap', packets)
