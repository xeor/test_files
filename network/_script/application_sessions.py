#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy", "cryptography", "h2==4.4.1", "dnspython", "aioquic"]
# ///
# Application protocols over real TLS 1.3 / QUIC sessions in memory (chain leaf, host test-files.example), in pcap/tls/:
# - http2_grpc.pcap: HTTP/2 GET, gRPC unary call (test_files.Greeter/SayHello, OK) and a trailers-only error (NOT_FOUND)
# - doh.pcap: DNS over HTTPS (RFC 8484) POST and GET ?dns=; dot.pcap: DNS over TLS (RFC 7858), two pipelined queries
# - doq.pcap: DNS over QUIC (RFC 9250), one query per stream
# Decrypt: tshark -o tls.keylog_file:application_keylog.txt (TLS) or -o tls.keylog_file:doq_keylog.txt (QUIC).
# In pcap/: websocket.pcap, plain ws:// upgrade (Sec-WebSocket-Accept computed), masked text, fragmented message, binary, ping/pong, close.
# Random per run except websocket.pcap. tshark protocol counts in pcap/tls/expected.json and pcap/expected.json.
import base64
import hashlib
import json
import ssl
import struct
import subprocess

import dns.message
import dns.rdatatype
import dns.rrset
import h2.config
import h2.connection
import h2.events
from aioquic.buffer import Buffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import StreamDataReceived
from aioquic.quic.packet import pull_quic_header
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from pcaplib import CLIENT, CLIENT_MAC, SERVER, SERVER_MAC, START, pcap_dir, tcp_exchange, tshark_env, tshark_version, write
from tls_sessions import HOST, MSS, Pair, chain, client_context, server_context

out = pcap_dir / 'tls'
KEYLOG = out / 'application_keylog.txt'
ANSWERS = {dns.rdatatype.A: '198.51.100.20', dns.rdatatype.AAAA: '2001:db8::20'}


def tls13_pair(alpn):
    client = client_context(chain / 'root_ca_cert.pem', KEYLOG, maximum=ssl.TLSVersion.TLSv1_3)
    server = server_context(chain / 'fullchain.pem', chain / 'leaf_key.pem', maximum=ssl.TLSVersion.TLSv1_3)
    if alpn:
        client.set_alpn_protocols([alpn])
        server.set_alpn_protocols([alpn])
    pair = Pair(client, server)
    assert pair.handshake() is None
    assert pair.client.version() == 'TLSv1.3'
    return pair


def read_all(side):
    data = b''
    while True:
        try:
            chunk = side.read(65536)
        except ssl.SSLWantReadError:
            return data
        if not chunk:
            return data
        data += chunk


def dns_answer(wire):
    query = dns.message.from_wire(wire)
    response = dns.message.make_response(query)
    question = query.question[0]
    response.answer.append(dns.rrset.from_text(question.name, 300, 'IN', question.rdtype, ANSWERS[question.rdtype]))
    return response.to_wire()


def dns_query(name, rdtype, identifier):
    query = dns.message.make_query(name, rdtype)
    query.id = identifier
    return query.to_wire()


# --- HTTP/2


def grpc_message(payload):
    return b'\x00' + struct.pack('>I', len(payload)) + payload


def protobuf_string(field, text):
    data = text.encode()
    return bytes([field << 3 | 2, len(data)]) + data


def respond(server, stream_id, headers, body):
    path = headers[b':path']
    if path.startswith(b'/dns-query'):
        wire = base64.urlsafe_b64decode(path.split(b'dns=')[1] + b'=' * (-len(path.split(b'dns=')[1]) % 4)) if b'dns=' in path else body
        answer = dns_answer(wire)
        server.send_headers(stream_id, [(b':status', b'200'), (b'content-type', b'application/dns-message'), (b'cache-control', b'max-age=300'),
                                        (b'content-length', str(len(answer)).encode())])
        server.send_data(stream_id, answer, end_stream=True)
    elif path == b'/test_files.Greeter/SayHello':
        name = body[7:].decode()
        if name == 'jane':
            server.send_headers(stream_id, [(b':status', b'200'), (b'content-type', b'application/grpc')])
            server.send_data(stream_id, grpc_message(protobuf_string(1, f'Hello {name}')))
            server.send_headers(stream_id, [(b'grpc-status', b'0')], end_stream=True)
        else:
            server.send_headers(stream_id, [(b':status', b'200'), (b'content-type', b'application/grpc'), (b'grpc-status', b'5'),
                                            (b'grpc-message', b'user not found')], end_stream=True)
    else:
        payload = b'{"country": "NO"}\n'
        server.send_headers(stream_id, [(b':status', b'200'), (b'content-type', b'application/json'), (b'content-length', str(len(payload)).encode())])
        server.send_data(stream_id, payload, end_stream=True)


def h2_session(requests):
    """requests: [(headers, body)]; returns flights. Each request is sent after the previous response ended."""
    pair = tls13_pair('h2')
    client = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding=None))
    server = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding=None))
    client.initiate_connection()
    server.initiate_connection()
    pending, streams, finished = list(requests), {}, set()

    def exchange():
        for _ in range(20):
            for tls, connection in ((pair.client, client), (pair.server, server)):
                data = connection.data_to_send()
                if data:
                    tls.write(data)
            moved = pair.pump()
            for event in server.receive_data(read_all(pair.server)):
                if isinstance(event, h2.events.RequestReceived):
                    streams[event.stream_id] = {'headers': dict(event.headers), 'body': b''}
                elif isinstance(event, h2.events.DataReceived):
                    streams[event.stream_id]['body'] += event.data
                    server.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    respond(server, event.stream_id, streams[event.stream_id]['headers'], streams[event.stream_id]['body'])
            for event in client.receive_data(read_all(pair.client)):
                if isinstance(event, h2.events.StreamEnded):
                    finished.add(event.stream_id)
            if not moved and not client.data_to_send(0) and not server.data_to_send(0):
                return

    exchange()
    for headers, body in pending:
        stream_id = client.get_next_available_stream_id()
        client.send_headers(stream_id, headers, end_stream=not body)
        if body:
            client.send_data(stream_id, body, end_stream=True)
        exchange()
        assert stream_id in finished, f'no response on stream {stream_id}'
    client.close_connection()
    exchange()
    return pair.flights


def request(path, method=b'GET', extra=(), body=b''):
    return [(b':method', method), (b':scheme', b'https'), (b':authority', HOST.encode()), (b':path', path), (b'user-agent', b'test-files/1.0'), *extra], body


def http2_grpc():
    grpc = [(b'content-type', b'application/grpc'), (b'te', b'trailers')]
    return h2_session([request(b'/data/countryinfo.json'),
                       request(b'/test_files.Greeter/SayHello', b'POST', grpc, grpc_message(protobuf_string(1, 'jane'))),
                       request(b'/test_files.Greeter/SayHello', b'POST', grpc, grpc_message(protobuf_string(1, 'nobody')))])


def doh():
    post = dns_query('test-files.example', 'A', 0)
    get = base64.urlsafe_b64encode(dns_query('test-files.example', 'AAAA', 0)).rstrip(b'=')
    accept = [(b'accept', b'application/dns-message')]
    return h2_session([request(b'/dns-query', b'POST', [*accept, (b'content-type', b'application/dns-message')], post),
                       request(b'/dns-query?dns=' + get, b'GET', accept)])


def dot():
    pair = tls13_pair(None)
    queries = [dns_query('test-files.example', 'A', 0x5301), dns_query('test-files.example', 'AAAA', 0x5302)]
    pair.client.write(b''.join(struct.pack('>H', len(q)) + q for q in queries))
    pair.pump()
    received = read_all(pair.server)
    answers = b''
    while received:
        length = struct.unpack('>H', received[:2])[0]
        answer = dns_answer(received[2:2 + length])
        answers += struct.pack('>H', len(answer)) + answer
        received = received[2 + length:]
    pair.server.write(answers)
    pair.pump()
    assert len(read_all(pair.client)) == len(answers)
    return pair.flights


# --- DNS over QUIC


def doq():
    keylog = out / 'doq_keylog.txt'
    datagrams = []
    with keylog.open('w') as secrets:
        client_config = QuicConfiguration(is_client=True, alpn_protocols=['doq'], server_name=HOST, cafile=str(chain / 'root_ca_cert.pem'),
                                          secrets_log_file=secrets)
        server_config = QuicConfiguration(is_client=False, alpn_protocols=['doq'])
        server_config.load_cert_chain(chain / 'fullchain.pem', chain / 'leaf_key.pem')
        client = QuicConnection(configuration=client_config)
        client_address, server_address = (CLIENT, 50853), (SERVER, 853)
        now = START
        client.connect(server_address, now=now)
        server, sent, answered, buffers = None, False, set(), {}
        for _ in range(60):
            now += 0.001
            moved = False
            for data, _ in client.datagrams_to_send(now=now):
                datagrams.append((True, data))
                if server is None:
                    header = pull_quic_header(Buffer(data=data), host_cid_length=client_config.connection_id_length)
                    server = QuicConnection(configuration=server_config, original_destination_connection_id=header.destination_cid)
                server.receive_datagram(data, client_address, now=now)
                moved = True
            if server:
                for data, _ in server.datagrams_to_send(now=now):
                    datagrams.append((False, data))
                    client.receive_datagram(data, server_address, now=now)
                    moved = True
                while (event := server.next_event()) is not None:
                    if isinstance(event, StreamDataReceived):
                        buffers[event.stream_id] = buffers.get(event.stream_id, b'') + event.data
                        if event.end_stream:
                            answer = dns_answer(buffers[event.stream_id][2:])
                            server.send_stream_data(event.stream_id, struct.pack('>H', len(answer)) + answer, end_stream=True)
            while (event := client.next_event()) is not None:
                if isinstance(event, StreamDataReceived) and event.end_stream:
                    answered.add(event.stream_id)
            if client._handshake_complete and not sent:
                for rdtype in ('A', 'AAAA'):
                    query = dns_query(HOST, rdtype, 0)  # RFC 9250: message ID 0
                    client.send_stream_data(client.get_next_available_stream_id(), struct.pack('>H', len(query)) + query, end_stream=True)
                sent = moved = True
            if len(answered) == 2 and not moved:
                break
        assert len(answered) == 2, 'DoQ answers missing'
        client.close(error_code=0)  # DOQ_NO_ERROR
        for data, _ in client.datagrams_to_send(now=now + 0.001):
            datagrams.append((True, data))
    packets = [(Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER) / UDP(sport=50853, dport=853) if from_client
                else Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=CLIENT) / UDP(sport=853, dport=50853)) / data for from_client, data in datagrams]
    return packets


# --- WebSocket (RFC 6455), plain


def ws_frame(opcode, payload, fin=True, mask=None):
    first = (0x80 if fin else 0) | opcode
    length = len(payload)
    header = bytes([first]) + (bytes([(0x80 if mask else 0) | length]) if length < 126 else bytes([(0x80 if mask else 0) | 126]) + struct.pack('>H', length))
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return header + mask + payload
    return header + payload


def websocket():
    key = base64.b64encode(hashlib.sha256(b'test-files websocket key').digest()[:16]).decode()
    accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
    upgrade = (f'GET /chat HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n'
               f'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\nOrigin: https://{HOST}\r\n\r\n').encode()
    switching = (f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n'
                 'Sec-WebSocket-Protocol: chat\r\n\r\n').encode()
    masks = [hashlib.sha256(f'mask {i}'.encode()).digest()[:4] for i in range(6)]
    exchange = [(True, upgrade), (False, switching),
                (True, ws_frame(0x1, b'{"type": "hello", "user": "jane"}', mask=masks[0])),
                (False, ws_frame(0x1, b'{"type": "welcome", "users": 3}')),
                (True, ws_frame(0x1, b'fragmented ', fin=False, mask=masks[1])), (True, ws_frame(0x0, b'message', mask=masks[2])),
                (True, ws_frame(0x2, bytes(range(16)), mask=masks[3])),
                (False, ws_frame(0x9, b'ping')), (True, ws_frame(0xA, b'ping', mask=masks[4])),
                (True, ws_frame(0x8, struct.pack('>H', 1000) + b'bye', mask=masks[5])), (False, ws_frame(0x8, struct.pack('>H', 1000)))]
    return tcp_exchange(CLIENT, SERVER, 49380, 80, exchange), accept


def protocols(path, options=()):
    env = tshark_env()
    lines = subprocess.run(['tshark', '-n', '-r', str(path), *options, '-T', 'fields', '-e', '_ws.col.protocol'], capture_output=True, text=True,
                           check=True, env=env, cwd=pcap_dir.parent.parent).stdout.splitlines()
    return {name: lines.count(name) for name in sorted(set(lines)) if name}


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    KEYLOG.unlink(missing_ok=True)
    write('tls/http2_grpc.pcap', tcp_exchange(CLIENT, SERVER, 49370, 443, http2_grpc(), mss=MSS))
    write('tls/doh.pcap', tcp_exchange(CLIENT, SERVER, 49371, 443, doh(), mss=MSS))
    write('tls/dot.pcap', tcp_exchange(CLIENT, SERVER, 49372, 853, dot(), mss=MSS))
    write('tls/doq.pcap', doq())
    packets, accept = websocket()
    write('websocket.pcap', packets)
    version = tshark_version()
    if version:
        keylog = f'tls.keylog_file:{KEYLOG.relative_to(pcap_dir.parent.parent)}'
        expected_path = out / 'expected.json'
        expected = json.loads(expected_path.read_text())
        for name in ('http2_grpc.pcap', 'doh.pcap', 'dot.pcap'):
            expected[name] = {version: {'without keylog': protocols(out / name), 'with application_keylog.txt': protocols(out / name, ['-o', keylog])}}
        doq_keylog = f'tls.keylog_file:{(out / "doq_keylog.txt").relative_to(pcap_dir.parent.parent)}'
        expected['doq.pcap'] = {version: {'without keylog': protocols(out / 'doq.pcap'), 'with doq_keylog.txt': protocols(out / 'doq.pcap', ['-o', doq_keylog])}}
        expected_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
        top = pcap_dir / 'expected.json'
        top_expected = json.loads(top.read_text())
        top_expected['websocket.pcap'] = {'Sec-WebSocket-Accept': accept, version: protocols(pcap_dir / 'websocket.pcap')}
        top.write_text(json.dumps(top_expected, indent=1, sort_keys=True) + '\n')
        for name in ('http2_grpc.pcap', 'doh.pcap', 'dot.pcap', 'doq.pcap'):
            print(name, json.dumps(expected[name][version]))
        print('websocket.pcap', json.dumps(top_expected['websocket.pcap']))
