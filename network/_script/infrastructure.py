#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy", "dnspython"]
# ///
# Infrastructure protocols: NTPv4 client/server; SNMPv2c get, walk, set (community private) and trap; syslog RFC 3164 and
# RFC 5424 over UDP; BGP OPEN (4-octet AS, route refresh), UPDATE announce and withdraw, KEEPALIVE, NOTIFICATION cease
# (AS 64500/64501, RFC 5398); OSPFv2 hellos with simple password p4ssw0rd; STP, RSTP and LLDP; AXFR of
# network/dns/test-files.example.zone over TCP and DNSSEC answers from the signed zone (A + RRSIG, DNSKEY, NXDOMAIN with
# NSEC); SIP call (INVITE/SDP, 180, 200, ACK, BYE) with RTP G.711 mu-law carrying sound/tone/dtmf_123A.wav and the same
# digits as RFC 4733 events. tshark protocols, key fields and expert errors in expected.json.
import json
import struct
import subprocess
import wave
from pathlib import Path

import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.zone
from scapy.asn1.asn1 import ASN1_INTEGER, ASN1_OID, ASN1_STRING, ASN1_TIME_TICKS
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import LLC, STP, Dot3, Ether
from scapy.layers.ntp import NTPHeader
from scapy.layers.snmp import SNMP, SNMPget, SNMPnext, SNMPresponse, SNMPset, SNMPtrapv2, SNMPvarbind
from scapy.packet import Raw
from scapy.utils import wrpcap

from pcaplib import CLIENT, CLIENT_MAC, ROUTER, ROUTER_MAC, SERVER, SERVER_MAC, START, pcap_dir, tcp_exchange, tshark_env, tshark_version, write

repo = Path(__file__).resolve().parent.parent.parent
written = {}


def save(name, packets, fields, gap=0.001):
    write(name, packets, gap)
    written[name] = fields


def udp(sport, dport, src=CLIENT, dst=SERVER, src_mac=CLIENT_MAC, dst_mac=SERVER_MAC):
    return Ether(src=src_mac, dst=dst_mac) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)


def reply(sport, dport):
    return udp(dport, sport, SERVER, CLIENT, SERVER_MAC, CLIENT_MAC)


# --- NTP, SNMP, syslog


def ntp():
    request = NTPHeader(leap=0, version=4, mode=3, stratum=0, poll=6, precision=-20, ref=0, orig=0, recv=0, sent=START)
    response = NTPHeader(leap=0, version=4, mode=4, stratum=2, poll=6, precision=-23, id='192.0.2.123', ref=START - 30, orig=START, recv=START + 0.0005,
                         sent=START + 0.0006)
    return [udp(40123, 123) / request, reply(40123, 123) / response]


SYS_DESCR, SYS_NAME, SYS_LOCATION = '1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.5.0', '1.3.6.1.2.1.1.6.0'


def snmp():
    get = SNMP(version=1, community='public', PDU=SNMPget(id=1, varbindlist=[SNMPvarbind(oid=ASN1_OID(SYS_DESCR))]))
    got = SNMP(version=1, community='public', PDU=SNMPresponse(id=1, varbindlist=[SNMPvarbind(oid=ASN1_OID(SYS_DESCR), value=ASN1_STRING(b'Linux sw1 6.12 test-files'))]))
    walk = []
    for number, (oid, following, value) in enumerate([(SYS_DESCR, '1.3.6.1.2.1.1.2.0', ASN1_OID('1.3.6.1.4.1.8072.3.2.10')),
                                                      ('1.3.6.1.2.1.1.2.0', '1.3.6.1.2.1.1.3.0', ASN1_TIME_TICKS(123456)),
                                                      ('1.3.6.1.2.1.1.3.0', '1.3.6.1.2.1.1.4.0', ASN1_STRING(b'ops@test-files.example'))], 2):
        walk += [udp(40161, 161) / SNMP(version=1, community='public', PDU=SNMPnext(id=number, varbindlist=[SNMPvarbind(oid=ASN1_OID(oid))])),
                 reply(40161, 161) / SNMP(version=1, community='public', PDU=SNMPresponse(id=number, varbindlist=[SNMPvarbind(oid=ASN1_OID(following), value=value)]))]
    setting = [SNMPvarbind(oid=ASN1_OID(SYS_LOCATION), value=ASN1_STRING(b'rack 4, row B'))]
    trap = SNMP(version=1, community='public', PDU=SNMPtrapv2(id=9, varbindlist=[
        SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.3.0'), value=ASN1_TIME_TICKS(123500)),
        SNMPvarbind(oid=ASN1_OID('1.3.6.1.6.3.1.1.4.1.0'), value=ASN1_OID('1.3.6.1.6.3.1.1.5.3')),  # linkDown
        SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.2.2.1.1.2'), value=ASN1_INTEGER(2))]))
    return ([udp(40161, 161) / get, reply(40161, 161) / got] + walk
            + [udp(40161, 161) / SNMP(version=1, community='private', PDU=SNMPset(id=8, varbindlist=setting)),
               reply(40161, 161) / SNMP(version=1, community='private', PDU=SNMPresponse(id=8, varbindlist=setting)),
               reply(40162, 162) / trap])


def syslog():
    messages = [b'<34>Jun 24 12:00:00 sw1 sshd[812]: Failed password for root from 203.0.113.66 port 52144 ssh2',
                b'<165>1 2013-06-24T12:00:01.000Z sw1.test-files.example app 1234 ID47 [exampleSDID@32473 iut="3" eventSource="Application"] '
                b'\xef\xbb\xbfUser jane logged in',
                b'<13>1 2013-06-24T12:00:02Z - - - - - no structured data, nil fields']
    return [udp(40514, 514) / message for message in messages]


# --- BGP


def bgp(kind, body=b''):
    return b'\xff' * 16 + struct.pack('>HB', 19 + len(body), kind) + body


def bgp_open(asn, router_id):
    capabilities = bytes([1, 4, 0, 1, 0, 1]) + bytes([65, 4]) + struct.pack('>I', asn) + bytes([2, 0])  # MP IPv4 unicast, 4-octet AS, route refresh
    parameters = bytes([2, len(capabilities)]) + capabilities
    return bgp(1, struct.pack('>BHH4sB', 4, asn, 90, bytes(map(int, router_id.split('.'))), len(parameters)) + parameters)


def bgp_session():
    attributes = (bytes([0x40, 1, 1, 0]) + bytes([0x40, 2, 6, 2, 1]) + struct.pack('>I', 64501) + bytes([0x40, 3, 4]) + bytes([198, 51, 100, 20])
                  + bytes([0x80, 4, 4]) + struct.pack('>I', 100))
    announce = bgp(2, struct.pack('>H', 0) + struct.pack('>H', len(attributes)) + attributes + bytes([24, 198, 51, 100]))
    withdraw = bgp(2, struct.pack('>H', 4) + bytes([24, 198, 51, 100]) + struct.pack('>H', 0))
    return [(True, bgp_open(64500, CLIENT)), (False, bgp_open(64501, SERVER)), (True, bgp(4)), (False, bgp(4)),
            (False, announce), (True, bgp(4)), (False, withdraw), (True, bgp(3, bytes([6, 2])))]  # NOTIFICATION cease, administrative shutdown


# --- OSPFv2, STP, LLDP


def checksum(data):
    data += b'\0' * (len(data) % 2)
    total = sum(struct.unpack(f'>{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ospf_hello(router_id, neighbors):
    body = struct.pack('>4sHBB I 4s4s', bytes([255, 255, 255, 0]), 10, 0x02, 1, 40, bytes(map(int, router_id.split('.'))), bytes(4))
    body += b''.join(bytes(map(int, n.split('.'))) for n in neighbors)
    header = struct.pack('>BBH4s4sHH', 2, 1, 24 + len(body), bytes(map(int, router_id.split('.'))), bytes(4), 0, 1)  # area 0, simple auth
    value = checksum(header + body)  # RFC 2328 D.4.3: the 64-bit authentication field is excluded
    return header[:12] + struct.pack('>H', value) + header[14:] + b'p4ssw0rd' + body


def ospf():
    multicast = '01:00:5e:00:00:05'
    first = Ether(src=ROUTER_MAC, dst=multicast) / IP(src=ROUTER, dst='224.0.0.5', proto=89, ttl=1, tos=0xC0) / Raw(ospf_hello(ROUTER, []))
    second = Ether(src=SERVER_MAC, dst=multicast) / IP(src='192.0.2.2', dst='224.0.0.5', proto=89, ttl=1, tos=0xC0) / Raw(ospf_hello('192.0.2.2', [ROUTER]))
    third = Ether(src=ROUTER_MAC, dst=multicast) / IP(src=ROUTER, dst='224.0.0.5', proto=89, ttl=1, tos=0xC0) / Raw(ospf_hello(ROUTER, ['192.0.2.2']))
    return [first, second, third]


def tlv(kind, value):
    return struct.pack('>H', kind << 9 | len(value)) + value


def lldp():
    mac = bytes.fromhex('020000000001')
    body = (tlv(1, b'\x04' + mac) + tlv(2, b'\x05ge-0/0/1') + tlv(3, struct.pack('>H', 120)) + tlv(4, b'uplink to core')
            + tlv(5, b'sw1.test-files.example') + tlv(6, b'test-files switch 1.0') + tlv(7, struct.pack('>HH', 0x0014, 0x0014))  # bridge + router
            + tlv(8, bytes([5, 1, 192, 0, 2, 1, 2, 0, 0, 0, 1, 0])) + tlv(0, b''))
    return Ether(src='02:00:00:00:00:01', dst='01:80:c2:00:00:0e', type=0x88CC) / Raw(body)


def stp_lldp():
    bridge = '02:00:00:00:00:01'
    config = Dot3(src=bridge, dst='01:80:c2:00:00:00') / LLC(dsap=0x42, ssap=0x42, ctrl=3) / STP(rootid=32768, rootmac=bridge, bridgeid=32768, bridgemac=bridge,
                                                                                                    portid=0x8001, hellotime=2, maxage=20, fwddelay=15)
    rstp = Dot3(src=bridge, dst='01:80:c2:00:00:00') / LLC(dsap=0x42, ssap=0x42, ctrl=3) / STP(version=2, bpdutype=2, bpduflags=0x3C, rootid=32768,
                                                                                                  rootmac=bridge, bridgeid=32768, bridgemac=bridge, portid=0x8001) / Raw(b'\x00')
    return [config, rstp, lldp()]


# --- DNS: AXFR and DNSSEC


ORIGIN = dns.name.from_text('test-files.example.')
NS1 = '198.51.100.53'


def canonical(name, rdataset):
    """RRset with rdata in RFC 4034 canonical order; the zone reader's order depends on hash randomization."""
    return dns.rrset.from_rdata_list(name, rdataset.ttl, sorted(rdataset, key=lambda rdata: rdata.to_digestable(ORIGIN)))


def dns_tcp(message):
    wire = message.to_wire()
    return struct.pack('>H', len(wire)) + wire


def axfr():
    zone = dns.zone.from_file(str(repo / 'network' / 'dns' / 'test-files.example.zone'), ORIGIN, relativize=False)
    query = dns.message.make_query(ORIGIN, dns.rdatatype.AXFR)
    query.id = 0x1301
    response = dns.message.make_response(query)
    soa = canonical(ORIGIN, zone.find_rdataset(ORIGIN, dns.rdatatype.SOA))
    records = [canonical(name, rdataset) for name, rdataset in zone.iterate_rdatasets()
               if rdataset.rdtype != dns.rdatatype.SOA]
    response.answer = [soa, *records, soa]  # RFC 5936: SOA first and last
    return tcp_exchange(CLIENT, NS1, 41053, 53, [(True, dns_tcp(query)), (False, dns_tcp(response))])


def dnssec():
    zone = dns.zone.from_file(str(repo / 'network' / 'dns' / 'test-files.example.signed.zone'), ORIGIN, relativize=False)

    def with_signature(name, rdtype):
        return [canonical(name, zone.find_rdataset(name, rdtype)), canonical(name, zone.find_rdataset(name, dns.rdatatype.RRSIG, rdtype))]

    packets = []
    for number, (qname, qtype) in enumerate([(ORIGIN, dns.rdatatype.A), (ORIGIN, dns.rdatatype.DNSKEY),
                                              (dns.name.from_text('missing.test-files.example.'), dns.rdatatype.A)], 1):
        query = dns.message.make_query(qname, qtype, want_dnssec=True)
        query.id = 0x2000 + number
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        if qname == ORIGIN:
            response.answer = with_signature(qname, qtype)
        else:
            response.set_rcode(dns.rcode.NXDOMAIN)
            owners = [name for name, node in zone.items() if node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.NSEC) and name < qname]
            covering = max(owners)  # canonical order: the NSEC whose owner precedes qname covers it
            assert zone.find_rdataset(covering, dns.rdatatype.NSEC)[0].next > qname or zone.find_rdataset(covering, dns.rdatatype.NSEC)[0].next == ORIGIN
            response.authority = with_signature(ORIGIN, dns.rdatatype.SOA) + with_signature(covering, dns.rdatatype.NSEC)
            if covering != ORIGIN:
                response.authority += with_signature(ORIGIN, dns.rdatatype.NSEC)  # no wildcard *.test-files.example
        packets += [udp(42000 + number, 53, dst=NS1) / Raw(query.to_wire()), udp(53, 42000 + number, NS1, CLIENT, SERVER_MAC, CLIENT_MAC) / Raw(response.to_wire())]
    return packets


# --- SIP + RTP


def mulaw(sample):
    sign = 0x80 if sample < 0 else 0
    magnitude = min(abs(sample), 32635) + 0x84
    exponent = max(0, magnitude.bit_length() - 8)
    mantissa = (magnitude >> (exponent + 3)) & 0x0F
    return ~(sign | exponent << 4 | mantissa) & 0xFF


SIP_CLIENT, SIP_SERVER = CLIENT, '198.51.100.60'
CALL = 'test-files-call-1@client.test-files.example'


def sip(first_line, headers, body=''):
    lines = [first_line, *headers, f'Content-Length: {len(body.encode())}', '', '']
    return ('\r\n'.join(lines) + body).encode()


def sip_call():
    sdp = (f'v=0\r\no=jane 1 1 IN IP4 {SIP_CLIENT}\r\ns=test-files\r\nc=IN IP4 {SIP_CLIENT}\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0 101\r\n'
           'a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-16\r\na=sendrecv\r\n')
    common = [f'From: "Jane" <sip:jane@test-files.example>;tag=1001', 'To: <sip:john@test-files.example>', f'Call-ID: {CALL}']
    via = f'Via: SIP/2.0/UDP {SIP_CLIENT}:5060;branch=z9hG4bK-test-files-1'
    invite = sip('INVITE sip:john@test-files.example SIP/2.0', [via, 'Max-Forwards: 70', *common, 'CSeq: 1 INVITE',
                                                              f'Contact: <sip:jane@{SIP_CLIENT}:5060>', 'Content-Type: application/sdp'], sdp)
    to_tagged = [common[0], common[1] + ';tag=2002', common[2]]
    trying = sip('SIP/2.0 100 Trying', [via, *common, 'CSeq: 1 INVITE'])
    ringing = sip('SIP/2.0 180 Ringing', [via, *to_tagged, 'CSeq: 1 INVITE'])
    answer_sdp = sdp.replace(SIP_CLIENT, SIP_SERVER).replace('o=jane', 'o=john').replace('40000', '50000')
    ok = sip('SIP/2.0 200 OK', [via, *to_tagged, 'CSeq: 1 INVITE', f'Contact: <sip:john@{SIP_SERVER}:5060>', 'Content-Type: application/sdp'], answer_sdp)
    ack = sip('ACK sip:john@198.51.100.60:5060 SIP/2.0', [via.replace('-1', '-2'), 'Max-Forwards: 70', *to_tagged, 'CSeq: 1 ACK'])
    bye = sip('BYE sip:john@198.51.100.60:5060 SIP/2.0', [via.replace('-1', '-3'), 'Max-Forwards: 70', *to_tagged, 'CSeq: 2 BYE'])
    bye_ok = sip('SIP/2.0 200 OK', [via.replace('-1', '-3'), *to_tagged, 'CSeq: 2 BYE'])
    out = udp(5060, 5060, SIP_CLIENT, SIP_SERVER)
    back = udp(5060, 5060, SIP_SERVER, SIP_CLIENT, SERVER_MAC, CLIENT_MAC)
    packets = [(0.0, out / invite), (0.01, back / trying), (0.2, back / ringing), (1.0, back / ok), (1.01, out / ack)]

    with wave.open(str(repo / 'sound' / 'tone' / 'dtmf_123A.wav')) as source:
        assert (source.getframerate(), source.getnchannels(), source.getsampwidth()) == (8000, 1, 2)
        samples = struct.unpack(f'<{source.getnframes()}h', source.readframes(source.getnframes()))
    rtp = udp(40000, 50000, SIP_CLIENT, SIP_SERVER)
    ssrc, sequence, timestamp, moment = 0x13062401, 1000, 160000, 1.02
    for start in range(0, len(samples), 160):
        payload = bytes(mulaw(s) for s in samples[start:start + 160]).ljust(160, b'\xff')
        marker = 0x80 if start == 0 else 0
        packets.append((moment, rtp / Raw(struct.pack('>BBHII', 0x80, marker | 0, sequence, timestamp, ssrc) + payload)))
        sequence, timestamp, moment = sequence + 1, timestamp + 160, moment + 0.02
    for digit in (1, 2, 3, 12):  # RFC 4733: 0-9, * = 10, # = 11, A-D = 12-15
        event_start = timestamp
        for duration, end in ((160, False), (320, False), (480, False), (640, True), (640, True), (640, True)):
            event = struct.pack('>BBH', digit, (0x80 if end else 0) | 10, duration)
            marker = 0x80 if duration == 160 else 0
            packets.append((moment, rtp / Raw(struct.pack('>BBHII', 0x80, marker | 101, sequence, event_start, ssrc) + event)))
            sequence, moment = sequence + 1, moment + 0.02
        timestamp = event_start + 800
    packets += [(moment + 0.5, out / bye), (moment + 0.51, back / bye_ok)]
    for offset, packet in packets:
        packet.time = START + offset
    return [packet for _, packet in packets]


# --- tshark


def dissect(path, fields):
    env = tshark_env()
    protocols = subprocess.run(['tshark', '-n', '-r', str(path), '-T', 'fields', '-e', '_ws.col.protocol'], capture_output=True, text=True, check=True, env=env)
    names = [line for line in protocols.stdout.splitlines() if line]
    values = subprocess.run(['tshark', '-n', '-r', str(path), '-T', 'fields', '-E', 'occurrence=a', '-E', 'aggregator=,', *[x for f in fields for x in ('-e', f)]],
                            capture_output=True, text=True, check=True, env=env)
    seen = {field: [] for field in fields}
    for line in values.stdout.splitlines():
        for field, value in zip(fields, line.split('\t')):
            if value and value not in seen[field]:
                seen[field].append(value)
    expert = subprocess.run(['tshark', '-n', '-r', str(path), '-q', '-z', 'expert,error'], capture_output=True, text=True, check=True, env=env)
    errors = [' '.join(line.split()) for line in expert.stdout.splitlines() if line.split()[:1] and line.split()[0].isdigit()]
    return {'protocols': {name: names.count(name) for name in sorted(set(names))}, 'fields (distinct)': seen, 'expert errors': errors}


if __name__ == '__main__':
    save('ntp_client_server.pcap', ntp(), ['ntp.flags.mode', 'ntp.stratum', 'ntp.refid'])
    save('snmp_v2c_get_walk_set_trap.pcap', snmp(), ['snmp.community', 'snmp.name', 'snmp.value.octets'])
    save('syslog_rfc3164_rfc5424.pcap', syslog(), ['syslog.facility', 'syslog.level', 'syslog.msg'])
    save('bgp_open_update_withdraw_notification.pcap', tcp_exchange(CLIENT, SERVER, 41179, 179, bgp_session()),
         ['bgp.type', 'bgp.open.myas', 'bgp.cap.4as', 'bgp.mp_reach_nlri_ipv4_prefix', 'bgp.nlri_prefix', 'bgp.withdrawn_prefix', 'bgp.notify.major_error'])
    save('ospf_hello_simple_password.pcap', ospf(), ['ospf.msg', 'ospf.srcrouter', 'ospf.auth.type', 'ospf.auth.simple'], gap=10)
    save('stp_rstp_lldp.pcap', stp_lldp(), ['stp.version', 'lldp.chassis.id.mac', 'lldp.port.id', 'lldp.tlv.system.name', 'lldp.mgn.addr.ip4'], gap=2)
    save('dns_axfr_and_dnssec.pcap', axfr() + dnssec(), ['dns.qry.type', 'dns.flags.rcode', 'dns.resp.type', 'dns.rrsig.type_covered', 'dns.nsec.next_domain_name'])
    wrpcap(str(pcap_dir / 'sip_rtp_call_dtmf.pcap'), sip_call())  # packet times set by sip_call()
    written['sip_rtp_call_dtmf.pcap'] = ['sip.Method', 'sip.Status-Code', 'rtp.p_type', 'rtpevent.event_id']
    version = tshark_version()
    if version:
        expected_path = pcap_dir / 'expected.json'
        expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}
        for name, fields in written.items():
            expected[name] = {version: dissect(pcap_dir / name, fields)}
        expected_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
        for name in written:
            print(name, json.dumps(expected[name][version])[:600])
