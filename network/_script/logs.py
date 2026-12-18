#!/usr/bin/env python3
# Zeek (TSV and JSON) and Suricata EVE logs for the events in network/pcap: the HTTP/TLS session, the SYN scan from
# 203.0.113.66 and the DNS tunnelling. Field sets follow Zeek 7 and Suricata 7 defaults.
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

log_dir = Path(__file__).resolve().parent.parent / 'log'
CLIENT, SERVER, RESOLVER, ATTACKER = '192.0.2.10', '198.51.100.20', '192.0.2.53', '203.0.113.66'
START = 1372075200.0
SCAN_PORTS = (21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 9200)
SECRET = b'FAKE exfiltrated data: AKIAIOSFODNN7EXAMPLE'
TUNNEL_QUERIES = [f'{SECRET[i:i + 20].hex()}.{i}.t.attacker.example' for i in range(0, len(SECRET), 20)]


def uid(n):
    """Zeek-style connection UID: 'C' + 17 base62 characters, derived from n."""
    alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
    value, out = int.from_bytes(hashlib.sha1(f'test_files {n}'.encode()).digest()), ''
    for _ in range(17):
        value, digit = divmod(value, 62)
        out += alphabet[digit]
    return 'C' + out


# --- Zeek
UNSET, EMPTY = '-', '(empty)'
SCHEMAS = {
    'conn': [('ts', 'time'), ('uid', 'string'), ('id.orig_h', 'addr'), ('id.orig_p', 'port'), ('id.resp_h', 'addr'), ('id.resp_p', 'port'),
             ('proto', 'enum'), ('service', 'string'), ('duration', 'interval'), ('orig_bytes', 'count'), ('resp_bytes', 'count'),
             ('conn_state', 'string'), ('local_orig', 'bool'), ('local_resp', 'bool'), ('missed_bytes', 'count'), ('history', 'string'),
             ('orig_pkts', 'count'), ('orig_ip_bytes', 'count'), ('resp_pkts', 'count'), ('resp_ip_bytes', 'count'),
             ('tunnel_parents', 'set[string]')],
    'dns': [('ts', 'time'), ('uid', 'string'), ('id.orig_h', 'addr'), ('id.orig_p', 'port'), ('id.resp_h', 'addr'), ('id.resp_p', 'port'),
            ('proto', 'enum'), ('trans_id', 'count'), ('rtt', 'interval'), ('query', 'string'), ('qclass', 'count'), ('qclass_name', 'string'),
            ('qtype', 'count'), ('qtype_name', 'string'), ('rcode', 'count'), ('rcode_name', 'string'), ('AA', 'bool'), ('TC', 'bool'),
            ('RD', 'bool'), ('RA', 'bool'), ('Z', 'count'), ('answers', 'vector[string]'), ('TTLs', 'vector[interval]'), ('rejected', 'bool')],
    'http': [('ts', 'time'), ('uid', 'string'), ('id.orig_h', 'addr'), ('id.orig_p', 'port'), ('id.resp_h', 'addr'), ('id.resp_p', 'port'),
             ('trans_depth', 'count'), ('method', 'string'), ('host', 'string'), ('uri', 'string'), ('referrer', 'string'),
             ('version', 'string'), ('user_agent', 'string'), ('origin', 'string'), ('request_body_len', 'count'),
             ('response_body_len', 'count'), ('status_code', 'count'), ('status_msg', 'string'), ('info_code', 'count'),
             ('info_msg', 'string'), ('tags', 'set[enum]'), ('username', 'string'), ('password', 'string'), ('proxied', 'set[string]'),
             ('orig_fuids', 'vector[string]'), ('orig_filenames', 'vector[string]'), ('orig_mime_types', 'vector[string]'),
             ('resp_fuids', 'vector[string]'), ('resp_filenames', 'vector[string]'), ('resp_mime_types', 'vector[string]')],
    'ssl': [('ts', 'time'), ('uid', 'string'), ('id.orig_h', 'addr'), ('id.orig_p', 'port'), ('id.resp_h', 'addr'), ('id.resp_p', 'port'),
            ('version', 'string'), ('cipher', 'string'), ('curve', 'string'), ('server_name', 'string'), ('resumed', 'bool'),
            ('last_alert', 'string'), ('next_protocol', 'string'), ('established', 'bool'), ('ssl_history', 'string'),
            ('cert_chain_fps', 'vector[string]'), ('client_cert_chain_fps', 'vector[string]'), ('sni_matches_cert', 'bool')],
    'notice': [('ts', 'time'), ('uid', 'string'), ('id.orig_h', 'addr'), ('id.orig_p', 'port'), ('id.resp_h', 'addr'), ('id.resp_p', 'port'),
               ('fuid', 'string'), ('file_mime_type', 'string'), ('file_desc', 'string'), ('proto', 'enum'), ('note', 'enum'), ('msg', 'string'),
               ('sub', 'string'), ('src', 'addr'), ('dst', 'addr'), ('p', 'port'), ('n', 'count'), ('peer_descr', 'string'),
               ('actions', 'set[enum]'), ('email_dest', 'set[string]'), ('suppress_for', 'interval')],
    'weird': [('ts', 'time'), ('uid', 'string'), ('id.orig_h', 'addr'), ('id.orig_p', 'port'), ('id.resp_h', 'addr'), ('id.resp_p', 'port'),
              ('name', 'string'), ('addl', 'string'), ('notice', 'bool'), ('peer', 'string'), ('source', 'string')],
}
records = {name: [] for name in SCHEMAS}


def conn_id(orig, orig_port, resp, resp_port):
    return {'id.orig_h': orig, 'id.orig_p': orig_port, 'id.resp_h': resp, 'id.resp_p': resp_port}


n = 0
for index, (qtype, qtype_name, answer) in enumerate([(1, 'A', SERVER), (28, 'AAAA', '2001:db8::20'), (16, 'TXT', 'TXT 11 v=spf1 -all')]):
    n += 1
    ts = START + 0.003 + index * 0.002
    ident = conn_id(CLIENT, 53003 + index * 2, RESOLVER, 53)
    records['conn'].append({'ts': ts, 'uid': uid(n), **ident, 'proto': 'udp', 'service': 'dns', 'duration': 0.001, 'orig_bytes': 36,
                            'resp_bytes': 52, 'conn_state': 'SF', 'local_orig': True, 'local_resp': True, 'missed_bytes': 0, 'history': 'Dd',
                            'orig_pkts': 1, 'orig_ip_bytes': 64, 'resp_pkts': 1, 'resp_ip_bytes': 80, 'tunnel_parents': set()})
    records['dns'].append({'ts': ts, 'uid': uid(n), **ident, 'proto': 'udp', 'trans_id': 0x1000 + 2 + index * 2, 'rtt': 0.001,
                           'query': 'test-files.example', 'qclass': 1, 'qclass_name': 'C_INTERNET', 'qtype': qtype, 'qtype_name': qtype_name,
                           'rcode': 0, 'rcode_name': 'NOERROR', 'AA': True, 'TC': False, 'RD': True, 'RA': True, 'Z': 0,
                           'answers': [answer], 'TTLs': [300.0], 'rejected': False})
n += 1
http_uid = uid(n)
ident = conn_id(CLIENT, 49152, SERVER, 80)
records['conn'].append({'ts': START + 0.012, 'uid': http_uid, **ident, 'proto': 'tcp', 'service': 'http', 'duration': 0.02, 'orig_bytes': 291,
                        'resp_bytes': 7412, 'conn_state': 'SF', 'local_orig': True, 'local_resp': False, 'missed_bytes': 0,
                        'history': 'ShADadFf', 'orig_pkts': 7, 'orig_ip_bytes': 571, 'resp_pkts': 9, 'resp_ip_bytes': 7772, 'tunnel_parents': set()})
records['http'].append({'ts': START + 0.015, 'uid': http_uid, **ident, 'trans_depth': 1, 'method': 'GET', 'host': 'test-files.example',
                        'uri': '/data/countryinfo.json', 'version': '1.1', 'user_agent': 'test_files/1.0', 'request_body_len': 0,
                        'response_body_len': 7213, 'status_code': 200, 'status_msg': 'OK', 'tags': set(), 'resp_fuids': ['FtestfilesJSON01'],
                        'resp_mime_types': ['application/json']})
records['http'].append({'ts': START + 0.019, 'uid': http_uid, **ident, 'trans_depth': 2, 'method': 'POST', 'host': 'test-files.example',
                        'uri': '/login', 'version': '1.1', 'request_body_len': 31, 'response_body_len': 0, 'status_code': 302,
                        'status_msg': 'Found', 'tags': set(), 'username': 'jane', 'password': 'p4ssw0rd',
                        'orig_fuids': ['FtestfilesPOST01'], 'orig_mime_types': ['text/plain']})
n += 1
tls_uid = uid(n)
ident = conn_id(CLIENT, 49153, SERVER, 443)
records['conn'].append({'ts': START + 0.03, 'uid': tls_uid, **ident, 'proto': 'tcp', 'service': 'ssl', 'duration': 0.03, 'orig_bytes': 1530,
                        'resp_bytes': 9850, 'conn_state': 'SF', 'local_orig': True, 'local_resp': False, 'missed_bytes': 0,
                        'history': 'ShADadFf', 'orig_pkts': 8, 'orig_ip_bytes': 1850, 'resp_pkts': 12, 'resp_ip_bytes': 10330,
                        'tunnel_parents': set()})
records['ssl'].append({'ts': START + 0.031, 'uid': tls_uid, **ident, 'version': 'TLSv13', 'cipher': 'TLS_AES_256_GCM_SHA384',
                       'curve': 'x25519', 'server_name': 'test-files.example', 'resumed': False, 'next_protocol': 'http/1.1',
                       'established': True, 'ssl_history': 'CsiI', 'sni_matches_cert': True})
records['weird'].append({'ts': START + 0.012, 'uid': http_uid, **ident, 'name': 'unescaped_special_URI_char', 'addl': '', 'notice': False,
                         'peer': 'zeek', 'source': 'HTTP'})
for index, port in enumerate(SCAN_PORTS):
    n += 1
    ts = START + 60 + index * 0.0002
    records['conn'].append({'ts': ts, 'uid': uid(n), **conn_id(ATTACKER, 40000 + port, SERVER, port), 'proto': 'tcp', 'duration': 0.0001,
                            'orig_bytes': 0, 'resp_bytes': 0, 'conn_state': 'S1' if port in (22, 80, 443) else 'REJ',
                            'local_orig': False, 'local_resp': False, 'missed_bytes': 0, 'history': 'Sh' if port in (22, 80, 443) else 'Sr',
                            'orig_pkts': 1, 'orig_ip_bytes': 40, 'resp_pkts': 1, 'resp_ip_bytes': 40, 'tunnel_parents': set()})
records['notice'].append({'ts': START + 61, 'proto': 'tcp', 'note': 'Scan::Port_Scan',
                          'msg': f'{ATTACKER} scanned at least 15 unique ports of host {SERVER} in 0m0s', 'sub': 'local',
                          'src': ATTACKER, 'dst': SERVER, 'actions': {'Notice::ACTION_LOG'}, 'suppress_for': 3600.0})
for index, query in enumerate(TUNNEL_QUERIES):
    n += 1
    ts = START + 120 + index * 0.5
    ident = conn_id(CLIENT, 54000 + index * 20, RESOLVER, 53)
    records['dns'].append({'ts': ts, 'uid': uid(n), **ident, 'proto': 'udp', 'trans_id': index * 20, 'query': query, 'qclass': 1,
                           'qclass_name': 'C_INTERNET', 'qtype': 16, 'qtype_name': 'TXT', 'AA': False, 'TC': False, 'RD': True, 'RA': False,
                           'Z': 0, 'rejected': False})
    records['conn'].append({'ts': ts, 'uid': uid(n), **ident, 'proto': 'udp', 'service': 'dns', 'orig_bytes': len(query) + 18,
                            'conn_state': 'S0', 'local_orig': True, 'local_resp': True, 'missed_bytes': 0, 'history': 'D', 'orig_pkts': 1,
                            'orig_ip_bytes': len(query) + 46, 'resp_pkts': 0, 'resp_ip_bytes': 0, 'tunnel_parents': set()})


def tsv_value(value, kind):
    if value is None:
        return UNSET
    if kind.startswith(('set[', 'vector[')):
        return ','.join(tsv_value(v, kind.split('[')[1][:-1]) for v in sorted(value, key=str)) if value else EMPTY
    if kind == 'bool':
        return 'T' if value else 'F'
    if kind in ('time', 'interval'):
        return f'{value:.6f}'
    return str(value) if value != '' else EMPTY


def zeek_time(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d-%H-%M-%S')


for directory in ('zeek', 'zeek/json'):
    (log_dir / directory).mkdir(parents=True, exist_ok=True)
for name, schema in SCHEMAS.items():
    rows = sorted(records[name], key=lambda r: r['ts'])
    header = ['#separator \\x09', '#set_separator\t,', f'#empty_field\t{EMPTY}', f'#unset_field\t{UNSET}', f'#path\t{name}',
              f'#open\t{zeek_time(START)}', '#fields\t' + '\t'.join(f for f, _ in schema), '#types\t' + '\t'.join(t for _, t in schema)]
    lines = ['\t'.join(tsv_value(row.get(field), kind) for field, kind in schema) for row in rows]
    (log_dir / 'zeek' / f'{name}.log').write_text('\n'.join(header + lines + [f'#close\t{zeek_time(START + 300)}']) + '\n')
    if name in ('conn', 'dns'):
        json_lines = [json.dumps({k: (sorted(v) if isinstance(v, set) else v) for k, v in row.items() if v is not None and v != set()},
                                 separators=(',', ':')) for row in rows]
        (log_dir / 'zeek' / 'json' / f'{name}.log').write_text('\n'.join(json_lines) + '\n')


# --- Suricata EVE JSON
def eve_time(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f') + '+0000'


eve = []
flow_ids = iter(range(1306240000000001, 1306240000001000))


def event(ts, event_type, src, sport, dst, dport, proto, **fields):
    eve.append({'timestamp': eve_time(ts), 'flow_id': next(flow_ids), 'in_iface': 'eth0', 'event_type': event_type,
                'src_ip': src, 'src_port': sport, 'dest_ip': dst, 'dest_port': dport, 'proto': proto, **fields})


event(START + 0.003, 'dns', CLIENT, 53003, RESOLVER, 53, 'UDP', dns={'version': 3, 'type': 'request', 'tx_id': 0, 'id': 4098,
                                                                     'rrname': 'test-files.example', 'rrtype': 'A'})
event(START + 0.004, 'dns', RESOLVER, 53, CLIENT, 53003, 'UDP', dns={'version': 3, 'type': 'response', 'tx_id': 0, 'id': 4098,
                                                                     'flags': '8580', 'qr': True, 'aa': True, 'rd': True, 'ra': True,
                                                                     'rcode': 'NOERROR', 'queries': [{'rrname': 'test-files.example', 'rrtype': 'A'}],
                                                                     'answers': [{'rrname': 'test-files.example', 'rrtype': 'A', 'ttl': 300,
                                                                                  'rdata': SERVER}]})
event(START + 0.015, 'http', CLIENT, 49152, SERVER, 80, 'TCP', tx_id=0, app_proto='http',
      http={'hostname': 'test-files.example', 'url': '/data/countryinfo.json', 'http_user_agent': 'test_files/1.0',
            'http_content_type': 'application/json', 'http_method': 'GET', 'protocol': 'HTTP/1.1', 'status': 200, 'length': 7213})
event(START + 0.019, 'http', CLIENT, 49152, SERVER, 80, 'TCP', tx_id=1, app_proto='http',
      http={'hostname': 'test-files.example', 'url': '/login', 'http_method': 'POST', 'protocol': 'HTTP/1.1', 'status': 302,
            'redirect': '/', 'length': 0})
event(START + 0.031, 'tls', CLIENT, 49153, SERVER, 443, 'TCP', app_proto='tls',
      tls={'subject': 'CN=test-files.example', 'issuerdn': 'CN=Test Files Intermediate CA', 'serial': '13:06:24', 'sni': 'test-files.example',
           'version': 'TLS 1.3', 'notbefore': '2013-06-24T00:00:00', 'notafter': '2033-06-24T00:00:00',
           'ja3': {'hash': 'e7d705a3286e19ea42f587b344ee6865'}, 'ja3s': {'hash': '15af977ce25de452b96affa2addb1036'},
           'ja4': 't13d1516h2_8daaf6152771_02713d6af862'})
for index, port in enumerate(SCAN_PORTS):
    if port in (22, 3306, 3389, 5432, 6379):
        signature = {22: (2001219, 'ET SCAN Potential SSH Scan'), 3306: (2010937, 'ET SCAN Suspicious inbound to mySQL port 3306'),
                     3389: (2023753, 'ET SCAN MS Terminal Server Traffic on Non-standard Port'),
                     5432: (2010939, 'ET SCAN Suspicious inbound to PostgreSQL port 5432'),
                     6379: (2027064, 'ET SCAN Possible Redis Scan')}[port]
        event(START + 60 + index * 0.0002, 'alert', ATTACKER, 40000 + port, SERVER, port, 'TCP', direction='to_server',
              alert={'action': 'allowed', 'gid': 1, 'signature_id': signature[0], 'rev': 1, 'signature': signature[1],
                     'category': 'Attempted Information Leak', 'severity': 2})
for index, query in enumerate(TUNNEL_QUERIES):
    event(START + 120 + index * 0.5, 'alert', CLIENT, 54000 + index * 20, RESOLVER, 53, 'UDP', app_proto='dns', direction='to_server',
          alert={'action': 'allowed', 'gid': 1, 'signature_id': 2025100 + index, 'rev': 1,
                 'signature': 'test_files DNS query with long hex label (possible tunnelling)', 'category': 'Potentially Bad Traffic',
                 'severity': 2}, dns={'query': [{'type': 'query', 'id': index * 20, 'rrname': query, 'rrtype': 'TXT', 'tx_id': 0}]})
event(START + 0.04, 'flow', CLIENT, 49152, SERVER, 80, 'TCP', app_proto='http',
      flow={'pkts_toserver': 7, 'pkts_toclient': 9, 'bytes_toserver': 571, 'bytes_toclient': 7772, 'start': eve_time(START + 0.012),
            'end': eve_time(START + 0.032), 'age': 0, 'state': 'closed', 'reason': 'timeout', 'alerted': False},
      tcp={'tcp_flags': '1b', 'tcp_flags_ts': '1b', 'tcp_flags_tc': '1b', 'syn': True, 'fin': True, 'psh': True, 'ack': True, 'state': 'closed'})
event(START + 0.012, 'anomaly', CLIENT, 49152, SERVER, 80, 'TCP', anomaly={'app_proto': 'http', 'type': 'applayer', 'event': 'REQUEST_FIELD_MISSING_COLON',
                                                                           'layer': 'proto_parser'})
eve.sort(key=lambda e: e['timestamp'])
eve.append({'timestamp': eve_time(START + 300), 'event_type': 'stats',
            'stats': {'uptime': 300, 'capture': {'kernel_packets': 120, 'kernel_drops': 0},
                      'decoder': {'pkts': 120, 'bytes': 31415, 'ipv4': 120, 'tcp': 68, 'udp': 52},
                      'detect': {'alert': sum(e['event_type'] == 'alert' for e in eve)}}})
(log_dir / 'suricata').mkdir(parents=True, exist_ok=True)
(log_dir / 'suricata' / 'eve.json').write_text('\n'.join(json.dumps(e, separators=(',', ':')) for e in eve) + '\n')
