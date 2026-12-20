#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["mrtparse"]
# ///
# MRT (RFC 6396) BGP dumps in mrt/, documentation prefixes and ASNs only, re-read with mrtparse into expected.json:
# - bview.20130624.1200.mrt: TABLE_DUMP_V2 PEER_INDEX_TABLE (IPv4 AS2 peer, IPv6 AS4 peer), RIB_IPV4_UNICAST and RIB_IPV6_UNICAST with
#   ORIGIN/AS_PATH/NEXT_HOP/MED/COMMUNITIES/LARGE_COMMUNITY, prepending, an AS_SET, and 198.51.100.0/25 more-specific from AS 64511 (hijack)
# - updates.20130624.1200.mrt(.gz): BGP4MP_STATE_CHANGE_AS4 Idle..Established, OPEN, KEEPALIVE, UPDATE announce (IPv4 and MP_REACH IPv6),
#   UPDATE withdraw, the hijack announcement, NOTIFICATION (Cease), state back to Idle
import gzip
import ipaddress
import json
import struct
from pathlib import Path

import mrtparse

out = Path(__file__).resolve().parent.parent / 'mrt'
START = 1372075200
COLLECTOR = ipaddress.ip_address('192.0.2.254')
LOCAL_AS, LOCAL_V4, LOCAL_V6 = 64500, ipaddress.ip_address('192.0.2.254'), ipaddress.ip_address('2001:db8::fe')
PEERS = [(ipaddress.ip_address('198.51.100.1'), ipaddress.ip_address('198.51.100.1'), 64501),  # (BGP ID, address, AS)
         (ipaddress.ip_address('203.0.113.1'), ipaddress.ip_address('2001:db8:1::1'), 65551)]
TABLE_DUMP_V2, BGP4MP = 13, 16
AS_SET, AS_SEQUENCE = 1, 2


def mrt(timestamp, kind, subtype, body):
    return struct.pack('>IHHI', timestamp, kind, subtype, len(body)) + body


def attribute(flags, code, value):
    if len(value) > 255:
        return struct.pack('>BBH', flags | 0x10, code, len(value)) + value
    return struct.pack('>BBB', flags, code, len(value)) + value


def as_path(*segments):
    return attribute(0x40, 2, b''.join(struct.pack('>BB', kind, len(asns)) + b''.join(struct.pack('>I', asn) for asn in asns) for kind, asns in segments))


def path_attributes(path, next_hop=None, med=None, communities=(), large=(), mp_next_hop=None, mp_full=None):
    data = attribute(0x40, 1, b'\x00') + as_path(*path)
    if next_hop:
        data += attribute(0x40, 3, next_hop.packed)
    if med is not None:
        data += attribute(0x80, 4, struct.pack('>I', med))
    if communities:
        data += attribute(0xC0, 8, b''.join(struct.pack('>HH', *c) for c in communities))
    if large:
        data += attribute(0xC0, 32, b''.join(struct.pack('>III', *c) for c in large))
    if mp_next_hop:  # TABLE_DUMP_V2 RIB entries carry only the next hop (RFC 6396 4.3.4)
        data += attribute(0x80, 14, bytes([16]) + mp_next_hop.packed)
    if mp_full:
        next_hop6, prefixes = mp_full
        data += attribute(0x80, 14, struct.pack('>HBB', 2, 1, 16) + next_hop6.packed + b'\x00' + b''.join(nlri(p) for p in prefixes))
    return data


def nlri(prefix):
    prefix = ipaddress.ip_network(prefix)
    return bytes([prefix.prefixlen]) + prefix.network_address.packed[:(prefix.prefixlen + 7) // 8]


ROUTES = [  # prefix, peer index, AS path segments, extra attributes
    ('192.0.2.0/24', 0, [(AS_SEQUENCE, [64501, 64496])], {'med': 10, 'communities': [(64501, 100)]}),
    ('198.51.100.0/24', 0, [(AS_SEQUENCE, [64501, 64497, 64497, 64497])], {'communities': [(64501, 200), (65535, 65281)]}),  # prepend, NO_EXPORT
    ('198.51.100.0/25', 0, [(AS_SEQUENCE, [64501, 64511])], {}),  # more-specific from an unexpected origin
    ('203.0.113.0/24', 0, [(AS_SEQUENCE, [64501, 64498]), (AS_SET, [64499, 64502])], {'large': [(65551, 1, 2)]}),
    ('2001:db8::/32', 1, [(AS_SEQUENCE, [65551, 64496])], {'large': [(65551, 100, 1)]}),
    ('2001:db8:beef::/48', 1, [(AS_SEQUENCE, [65551, 65550, 64511])], {}),
]


def bview():
    peers = b''
    for bgp_id, address, asn in PEERS:
        peer_type = 0x02 | (0x01 if address.version == 6 else 0)  # always AS4
        peers += bytes([peer_type]) + bgp_id.packed + address.packed + struct.pack('>I', asn)
    view = b'test-files'
    data = mrt(START, TABLE_DUMP_V2, 1, COLLECTOR.packed + struct.pack('>H', len(view)) + view + struct.pack('>H', len(PEERS)) + peers)
    for sequence, (prefix, peer, path, extra) in enumerate(ROUTES):
        v6 = ipaddress.ip_network(prefix).version == 6
        address = PEERS[peer][1]
        attributes = path_attributes(path, None if v6 else address, mp_next_hop=address if v6 else None, **extra)
        entry = struct.pack('>HIH', peer, START - 3600, len(attributes)) + attributes
        data += mrt(START, TABLE_DUMP_V2, 4 if v6 else 2, struct.pack('>I', sequence) + nlri(prefix) + struct.pack('>H', 1) + entry)
    return data


def bgp_message(kind, body):
    return b'\xff' * 16 + struct.pack('>HB', 19 + len(body), kind) + body


def update(withdrawn=(), attributes=b'', announced=()):
    withdrawn_bytes = b''.join(nlri(p) for p in withdrawn)
    return bgp_message(2, struct.pack('>H', len(withdrawn_bytes)) + withdrawn_bytes + struct.pack('>H', len(attributes)) + attributes
                       + b''.join(nlri(p) for p in announced))


def bgp4mp(timestamp, subtype, peer, payload):
    _, address, asn = PEERS[peer]
    local = LOCAL_V6 if address.version == 6 else LOCAL_V4
    afi = 2 if address.version == 6 else 1
    return mrt(timestamp, BGP4MP, subtype, struct.pack('>IIHH', asn, LOCAL_AS, 0, afi) + address.packed + local.packed + payload)


def updates():
    STATE_CHANGE_AS4, MESSAGE_AS4 = 5, 4
    t, peer4 = START, PEERS[0]
    states = [(1, 3), (3, 4), (4, 5), (5, 6)]  # Idle->Active->OpenSent->OpenConfirm->Established
    records = [bgp4mp(t, STATE_CHANGE_AS4, 0, struct.pack('>HH', *s)) for s in states[:2]]
    capabilities = bytes([2, 6, 65, 4]) + struct.pack('>I', peer4[2])  # 4-octet AS
    open_body = struct.pack('>BHH', 4, peer4[2], 90) + peer4[0].packed + bytes([len(capabilities)]) + capabilities
    records.append(bgp4mp(t, MESSAGE_AS4, 0, bgp_message(1, open_body)))
    records += [bgp4mp(t, STATE_CHANGE_AS4, 0, struct.pack('>HH', *s)) for s in states[2:]]
    records.append(bgp4mp(t, MESSAGE_AS4, 0, bgp_message(4, b'')))
    records.append(bgp4mp(t + 1, MESSAGE_AS4, 0, update(attributes=path_attributes([(AS_SEQUENCE, [64501, 64496])], peer4[1], med=10, communities=[(64501, 100)]),
                                                         announced=['192.0.2.0/24'])))
    records.append(bgp4mp(t + 2, MESSAGE_AS4, 1, update(attributes=path_attributes([(AS_SEQUENCE, [65551, 64496])], large=[(65551, 100, 1)],
                                                                                   mp_full=(PEERS[1][1], ['2001:db8::/32'])))))
    records.append(bgp4mp(t + 30, MESSAGE_AS4, 0, update(withdrawn=['192.0.2.0/24'])))
    records.append(bgp4mp(t + 60, MESSAGE_AS4, 0, update(attributes=path_attributes([(AS_SEQUENCE, [64501, 64511])], peer4[1]), announced=['198.51.100.0/25'])))
    records.append(bgp4mp(t + 90, MESSAGE_AS4, 0, bgp_message(3, bytes([6, 2]))))  # Cease / Administrative Shutdown
    records.append(bgp4mp(t + 90, STATE_CHANGE_AS4, 0, struct.pack('>HH', 6, 1)))
    return b''.join(records)


def summarize(path):
    summary = []
    for entry in mrtparse.Reader(str(path)):
        data = entry.data
        if entry.err:
            raise RuntimeError(f'{path.name}: mrtparse error {entry.err}: {entry.err_msg}')
        item = {'type': list(data['type'].values())[0], 'subtype': list(data['subtype'].values())[0]}
        if 'prefix' in data:
            item['prefix'] = f"{data['prefix']}/{data['length']}"
            item['as_path'] = [{list(segment['type'].values())[0]: segment['value']} for attr in data['rib_entries'][0]['path_attributes'] if list(attr['type'].values())[0] == 'AS_PATH'
                               for segment in attr['value']]
        if 'peer_entries' in data:
            item['peers'] = [(p['peer_ip'], p['peer_as']) for p in data['peer_entries']]
        if 'bgp_message' in data:
            message = data['bgp_message']
            item['bgp'] = list(message['type'].values())[0]
            routes = [f"{r['prefix']}/{r['length']}" for r in message.get('nlri', [])]
            routes += [f"{r['prefix']}/{r['length']}" for attr in message.get('path_attributes', []) if list(attr['type'].values())[0] == 'MP_REACH_NLRI'
                       for r in attr['value'].get('nlri', [])]
            if routes:
                item['announced'] = routes
            if message.get('withdrawn_routes'):
                item['withdrawn'] = [f"{r['prefix']}/{r['length']}" for r in message['withdrawn_routes']]
        if 'old_state' in data:
            item['state'] = f"{list(data['old_state'].values())[0]} -> {list(data['new_state'].values())[0]}"
        summary.append(item)
    return summary


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    files = {'bview.20130624.1200.mrt': bview(), 'updates.20130624.1200.mrt': updates()}
    for name, data in files.items():
        (out / name).write_bytes(data)
    (out / 'updates.20130624.1200.mrt.gz').write_bytes(gzip.compress(files['updates.20130624.1200.mrt'], mtime=0))
    expected = {name: summarize(out / name) for name in files}
    expected['updates.20130624.1200.mrt.gz'] = 'same records as updates.20130624.1200.mrt'
    expected['mrtparse'] = mrtparse.__version__ if hasattr(mrtparse, '__version__') else 'see uv lock'
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print(json.dumps(expected, indent=1)[:3500])
