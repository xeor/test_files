#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy"]
# ///
# Proxy and firewall logs in log/, by hand, one scenario: client 192.0.2.10 (jane) through the proxy/LB to countryinfo 198.51.100.20,
# attacker 203.0.113.66 probing. Every line's meaning is in log/expected.json.
# - squid/access.log: native format; MISS, HIT, CONNECT tunnel, DENIED by ACL, 407 auth required, ABORTED, user in the ident field
# - haproxy/haproxy.log: syslog-prefixed httplog (captured Host header, termination states ----, PR--, SC--, cD--, sH--) and tcplog
# - envoy/access.log (default text format, flags -, UF, UH, NR, UT, RL), envoy/access.json (JSON format, same requests)
# - pf/pflog.pcap: pflog link type 117 (FreeBSD header, 61 bytes + pad): block/pass with rule numbers; tshark fields in expected.json
import json
import struct
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP

from pcaplib import ATTACKER, CLIENT, SERVER, pcap, tshark_env, tshark_version

log_dir = Path(__file__).resolve().parent.parent / 'log'
T0 = datetime(2013, 6, 24, 12, 0, tzinfo=UTC)
HOST = 'test-files.example'
UA = 'curl/8.5.0'

SQUID = [  # (offset s, elapsed ms, client, code/status, bytes, method, url, user, hierarchy, type, meaning)
    (0.123, 245, CLIENT, 'TCP_MISS/200', 1543, 'GET', f'http://{HOST}/', 'jane', f'HIER_DIRECT/{SERVER}', 'text/html', 'miss, fetched'),
    (1.456, 2, CLIENT, 'TCP_MEM_HIT/200', 1550, 'GET', f'http://{HOST}/', 'jane', 'HIER_NONE/-', 'text/html', 'memory hit'),
    (2.010, 15032, CLIENT, 'TCP_TUNNEL/200', 48211, 'CONNECT', f'{HOST}:443', 'jane', f'HIER_DIRECT/{SERVER}', '-', 'HTTPS tunnel'),
    (3.500, 0, CLIENT, 'TCP_DENIED/403', 3900, 'GET', 'http://malware.test-files.example/payload.bin', 'jane', 'HIER_NONE/-', 'text/html', 'blocked by ACL'),
    (4.000, 0, ATTACKER, 'TCP_DENIED/407', 4100, 'GET', f'http://{HOST}/admin', '-', 'HIER_NONE/-', 'text/html', 'proxy auth required'),
    (5.250, 30001, CLIENT, 'TCP_MISS_ABORTED/000', 0, 'GET', f'http://{HOST}/slow', 'jane', f'HIER_DIRECT/{SERVER}', '-', 'client aborted'),
    (6.000, 87, CLIENT, 'TCP_REFRESH_MODIFIED/200', 2210, 'GET', f'http://{HOST}/api/countries?q=NO', 'jane', f'HIER_DIRECT/{SERVER}', 'application/json',
     'revalidated, changed'),
]

HAPROXY = [  # (offset, client, port, frontend, backend/server, Tq/Tw/Tc/Tr/Ta, status, bytes, termination, request, meaning)
    (0.100, CLIENT, 51234, 'fe_https~', 'be_countryinfo/app1', '0/0/1/12/13', 200, 1543, '----', 'GET /api/countries HTTP/1.1', 'normal'),
    (1.200, ATTACKER, 40001, 'fe_https~', 'fe_https/<NOSRV>', '0/-1/-1/-1/0', 403, 192, 'PR--', 'GET /admin HTTP/1.1', 'denied by http-request deny'),
    (2.300, CLIENT, 51240, 'fe_https~', 'be_countryinfo/<NOSRV>', '0/0/-1/-1/0', 503, 217, 'SC--', 'GET /api/countries HTTP/1.1', 'no server available'),
    (3.400, CLIENT, 51242, 'fe_https~', 'be_countryinfo/app2', '0/0/1/-1/30002', 504, 194, 'sH--', 'GET /slow HTTP/1.1', 'server timeout before headers'),
    (4.500, ATTACKER, 40007, 'fe_https~', 'fe_https/<NOSRV>', '-1/-1/-1/-1/5001', 408, 212, 'cR--', '<BADREQ>', 'client timeout on request'),
    (5.600, CLIENT, 51250, 'fe_https~', 'be_countryinfo/app1', '0/0/0/3/15000', 200, 4096, 'cD--', 'GET /stream HTTP/1.1', 'client data timeout'),
]

ENVOY = [  # (offset, method, path, protocol, status, flags, rx, tx, duration, upstream time, xff, request id, upstream, meaning)
    (0.050, 'GET', '/api/countries', 'HTTP/1.1', 200, '-', 0, 1543, 13, '12', CLIENT, '6f1b0c2e-0000-4000-8000-000000000001', '10.0.0.5:8080', 'normal'),
    (1.050, 'POST', '/api/login', 'HTTP/2', 401, '-', 46, 27, 5, '4', CLIENT, '6f1b0c2e-0000-4000-8000-000000000002', '10.0.0.5:8080', 'wrong password'),
    (2.050, 'GET', '/api/countries', 'HTTP/1.1', 503, 'UF', 0, 91, 1, '-', CLIENT, '6f1b0c2e-0000-4000-8000-000000000003', '10.0.0.6:8080',
     'upstream connection failure'),
    (3.050, 'GET', '/api/countries', 'HTTP/1.1', 503, 'UH', 0, 19, 0, '-', CLIENT, '6f1b0c2e-0000-4000-8000-000000000004', '-', 'no healthy upstream'),
    (4.050, 'GET', '/.env', 'HTTP/1.1', 404, 'NR', 0, 0, 0, '-', ATTACKER, '6f1b0c2e-0000-4000-8000-000000000005', '-', 'no route'),
    (5.050, 'GET', '/slow', 'HTTP/1.1', 504, 'UT', 0, 24, 15000, '-', CLIENT, '6f1b0c2e-0000-4000-8000-000000000006', '10.0.0.5:8080', 'upstream timeout'),
    (6.050, 'GET', '/api/countries', 'HTTP/1.1', 429, 'RL', 0, 18, 0, '-', ATTACKER, '6f1b0c2e-0000-4000-8000-000000000007', '-', 'local rate limit'),
]


def at(offset):
    return T0 + timedelta(seconds=offset)


def squid():
    lines = [f'{at(o).timestamp():.3f} {elapsed:6d} {client} {code} {size} {method} {url} {user} {hier} {kind}'
             for o, elapsed, client, code, size, method, url, user, hier, kind, _ in SQUID]
    return '\n'.join(lines) + '\n', [{'line': n + 1, 'meaning': row[-1]} for n, row in enumerate(SQUID)]


def haproxy():
    lines = []
    for o, client, port, frontend, backend, timers, status, size, term, request, _ in HAPROXY:
        stamp = at(o)
        accept = stamp.strftime('%d/%b/%Y:%H:%M:%S.') + f'{stamp.microsecond // 1000:03d}'
        lines.append(f'{stamp:%b %d %H:%M:%S} lb1 haproxy[1234]: {client}:{port} [{accept}] {frontend} {backend} {timers} {status} {size} - - {term} '
                     f'3/3/1/1/0 0/0 {{{HOST}|{UA}}} "{request}"')
    stamp = at(7)
    lines.append(f'{stamp:%b %d %H:%M:%S} lb1 haproxy[1234]: {CLIENT}:51260 [{stamp:%d/%b/%Y:%H:%M:%S}.000] fe_postgres be_postgres/db1 1/0/3600005 '
                 f'2412 -- 2/1/1/1/0 0/0')
    meanings = [{'line': n + 1, 'termination': row[8], 'meaning': row[-1]} for n, row in enumerate(HAPROXY)]
    meanings.append({'line': len(lines), 'format': 'tcplog', 'meaning': 'TCP proxy session of 1 h, closed normally'})
    return '\n'.join(lines) + '\n', meanings


def envoy():
    text, docs = [], []
    for o, method, path, protocol, status, flags, rx, tx, duration, upstream_time, xff, request_id, upstream, _ in ENVOY:
        start = at(o).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        text.append(f'[{start}] "{method} {path} {protocol}" {status} {flags} {rx} {tx} {duration} {upstream_time} "{xff}" "{UA}" "{request_id}" '
                    f'"{HOST}" "{upstream}"')
        docs.append({'start_time': start, 'method': method, 'path': path, 'protocol': protocol, 'response_code': status, 'response_flags': flags,
                     'bytes_received': rx, 'bytes_sent': tx, 'duration': duration,
                     'upstream_service_time': None if upstream_time == '-' else int(upstream_time), 'x_forwarded_for': xff, 'user_agent': UA,
                     'request_id': request_id, 'authority': HOST, 'upstream_host': None if upstream == '-' else upstream})
    meanings = [{'line': n + 1, 'flags': row[5], 'meaning': row[-1]} for n, row in enumerate(ENVOY)]
    return '\n'.join(text) + '\n', ''.join(json.dumps(doc, separators=(',', ':')) + '\n' for doc in docs), meanings


# --- pflog

PF_PASS, PF_DROP = 0, 1
PF_IN, PF_OUT = 1, 2
AF_INET = 2
RULES = {0: 'block log all', 1: 'block drop in log quick on em0 from 203.0.113.66', 2: 'pass in log on em0 proto tcp to 198.51.100.20 port 443',
         3: 'pass out log on em0 keep state'}
PFLOG = [  # (offset, action, rule, direction, packet)
    (0.0, PF_DROP, 1, PF_IN, IP(src=ATTACKER, dst=SERVER, ttl=52) / TCP(sport=40001, dport=22, flags='S', seq=1)),
    (0.1, PF_PASS, 2, PF_IN, IP(src=CLIENT, dst=SERVER, ttl=63) / TCP(sport=51234, dport=443, flags='S', seq=1000)),
    (0.2, PF_DROP, 0, PF_IN, IP(src='192.0.2.77', dst=SERVER, ttl=60) / TCP(sport=33000, dport=23, flags='S', seq=7)),
    (0.3, PF_DROP, 0, PF_IN, IP(src='192.0.2.77', dst=SERVER, ttl=60) / TCP(sport=33000, dport=3389, flags='S', seq=7)),
    (0.4, PF_DROP, 0, PF_IN, IP(src='192.0.2.77', dst=SERVER, ttl=60) / UDP(sport=33001, dport=161)),
    (0.5, PF_DROP, 1, PF_IN, IP(src=ATTACKER, dst=SERVER, ttl=52) / ICMP(type=8, id=1, seq=1)),
    (0.6, PF_PASS, 3, PF_OUT, IP(src=SERVER, dst='192.0.2.53', ttl=64) / UDP(sport=53000, dport=53)),
]


def pflog_header(action, rule, direction):
    """FreeBSD struct pfloghdr up to pad: length = offsetof(pad) = 61, packet starts at BPF_WORDALIGN(61) = 64."""
    ifname, ruleset = b'em0'.ljust(16, b'\0'), bytes(16)
    header = struct.pack('>BBBB', 61, AF_INET, action, 0) + ifname + ruleset + struct.pack('>IIiiiiB', rule, 0xFFFFFFFF, -1, -1, -1, -1, direction)
    assert len(header) == 61
    return header + bytes(3)


def pflog():
    return pcap([(int((T0.timestamp() + o) * 1e9), pflog_header(action, rule, direction) + bytes(packet))
                 for o, action, rule, direction, packet in PFLOG], linktype=117)


def dissect_pflog(path):
    fields = ['pflog.action', 'pflog.rulenr', 'pflog.dir', 'pflog.ifname', 'ip.src', 'ip.dst', 'tcp.dstport', 'udp.dstport', 'icmp.type']
    result = subprocess.run(['tshark', '-n', '-r', str(path), '-T', 'fields', '-E', 'separator=|', *[x for f in fields for x in ('-e', f)]],
                            capture_output=True, text=True, check=True, env=tshark_env())
    return [dict(zip(fields, line.split('|'))) for line in result.stdout.splitlines()]


if __name__ == '__main__':
    squid_text, squid_meaning = squid()
    haproxy_text, haproxy_meaning = haproxy()
    envoy_text, envoy_json, envoy_meaning = envoy()
    files = {'squid/access.log': squid_text, 'haproxy/haproxy.log': haproxy_text, 'envoy/access.log': envoy_text, 'envoy/access.json': envoy_json}
    for name, text in files.items():
        (log_dir / name).parent.mkdir(parents=True, exist_ok=True)
        (log_dir / name).write_text(text)
    pflog_path = log_dir / 'pf/pflog.pcap'
    pflog_path.parent.mkdir(exist_ok=True)
    pflog_path.write_bytes(pflog())
    expected_path = log_dir / 'expected.json'
    expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}
    expected |= {'squid/access.log': squid_meaning, 'haproxy/haproxy.log': haproxy_meaning, 'envoy/access.log': envoy_meaning,
                 'envoy/access.json': 'same requests as envoy/access.log, one JSON object per line',
                 'pf/pflog.pcap': {'rules': {str(n): rule for n, rule in RULES.items()}}}
    version = tshark_version()
    if version:
        dissected = dissect_pflog(pflog_path)
        assert [row['pflog.rulenr'] for row in dissected] == [str(row[2]) for row in PFLOG], dissected
        expected['pf/pflog.pcap'][version] = dissected
    expected_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
    print(json.dumps(expected.get('pf/pflog.pcap'), indent=1)[:2500])
