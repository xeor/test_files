#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy", "aioquic", "paramiko"]
# ///
# Real encrypted sessions run in memory, written as captures:
# - QUIC + HTTP/3 with crypto/certificate/chain; decrypt with quic_keylog.txt (tshark -o tls.keylog_file:quic_keylog.txt)
# - SSH 2.0: password login (jane / p4ssw0rd) and `id` (keys are random per run)
import socket
import threading
import time
from pathlib import Path

import paramiko
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import pull_quic_header
from aioquic.buffer import Buffer
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

root = Path(__file__).resolve().parent.parent
chain = root.parent / 'crypto' / 'certificate' / 'chain'
pcap_dir = root / 'pcap'
CLIENT, SERVER = '192.0.2.10', '198.51.100.20'
CLIENT_MAC, SERVER_MAC = '02:00:00:00:00:10', '02:00:00:00:00:20'
START = 1372075200.0


def frame(from_client):
    if from_client:
        return Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER)
    return Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=CLIENT)


def timed(packets):
    for index, packet in enumerate(packets):
        packet.time = START + index * 0.001
    return packets


# --- QUIC + HTTP/3
keylog = pcap_dir / 'quic_keylog.txt'
with keylog.open('w') as secrets:
    client_config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name='test-files.example',
                                      cafile=str(chain / 'root_ca_cert.pem'), secrets_log_file=secrets)
    server_config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    server_config.load_cert_chain(chain / 'fullchain.pem', chain / 'leaf_key.pem')
    client = QuicConnection(configuration=client_config)
    client_h3 = H3Connection(client)
    client_address, server_address = (CLIENT, 50443), (SERVER, 443)
    now = START
    client.connect(server_address, now=now)
    server = server_h3 = None
    datagrams = []
    request_sent = response_sent = False
    response = {'headers': None, 'body': b''}
    body = b'{"countryinfo": "test_files"}\n'

    for _ in range(50):
        now += 0.001
        moved = False
        for data, _ in client.datagrams_to_send(now=now):
            datagrams.append((True, data))
            if server is None:
                header = pull_quic_header(Buffer(data=data), host_cid_length=client_config.connection_id_length)
                server = QuicConnection(configuration=server_config, original_destination_connection_id=header.destination_cid)
                server_h3 = H3Connection(server)
            server.receive_datagram(data, client_address, now=now)
            moved = True
        if server:
            for data, _ in server.datagrams_to_send(now=now):
                datagrams.append((False, data))
                client.receive_datagram(data, server_address, now=now)
                moved = True
            while (event := server.next_event()) is not None:
                for h3_event in server_h3.handle_event(event):
                    if isinstance(h3_event, HeadersReceived) and not response_sent:
                        server_h3.send_headers(h3_event.stream_id, [(b':status', b'200'), (b'content-type', b'application/json'),
                                                                    (b'server', b'test_files')])
                        server_h3.send_data(h3_event.stream_id, body, end_stream=True)
                        response_sent = True
        while (event := client.next_event()) is not None:
            for h3_event in client_h3.handle_event(event):
                if isinstance(h3_event, HeadersReceived):
                    response['headers'] = h3_event.headers
                elif isinstance(h3_event, DataReceived):
                    response['body'] += h3_event.data
        if client._handshake_complete and not request_sent:
            stream_id = client.get_next_available_stream_id()
            client_h3.send_headers(stream_id, [(b':method', b'GET'), (b':scheme', b'https'), (b':authority', b'test-files.example'),
                                               (b':path', b'/data/countryinfo.json'), (b'user-agent', b'test_files/1.0')], end_stream=True)
            request_sent = True
            moved = True
        if response['body'] == body and not moved:
            break
    if response['body'] != body:
        raise RuntimeError(f'HTTP/3 exchange incomplete: {response}')
    client.close(error_code=0)
    for data, _ in client.datagrams_to_send(now=now + 0.001):
        datagrams.append((True, data))

wrpcap(str(pcap_dir / 'quic_http3_session.pcap'), timed([
    frame(from_client) / UDP(sport=50443 if from_client else 443, dport=443 if from_client else 50443) / data
    for from_client, data in datagrams]))


# --- SSH: paramiko client and server over an in-process socket pair, every byte recorded in order
class Recorder:
    """Socket wrapper that logs sent bytes as (from_client, data)."""

    def __init__(self, sock, from_client, log, lock):
        self.sock, self.from_client, self.log, self.lock = sock, from_client, log, lock

    def send(self, data):
        sent = self.sock.send(data)
        with self.lock:
            self.log.append((self.from_client, bytes(data[:sent])))
        return sent

    def sendall(self, data):
        while data:
            data = data[self.send(data):]

    def __getattr__(self, name):
        return getattr(self.sock, name)


class Server(paramiko.ServerInterface):
    def __init__(self):
        self.exec_channel = None

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ('jane', 'p4ssw0rd') else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == 'session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        if command != b'id':
            return False
        self.exec_channel = channel
        return True


log, lock = [], threading.Lock()
client_sock, server_sock = socket.socketpair()
server_transport = paramiko.Transport(Recorder(server_sock, False, log, lock))
server_transport.local_version = 'SSH-2.0-OpenSSH_9.6 test_files'
server_transport.add_server_key(paramiko.ECDSAKey.generate())
handler = Server()
server_negotiated = threading.Event()
server_transport.start_server(event=server_negotiated, server=handler)  # with an event it does not block
client_transport = paramiko.Transport(Recorder(client_sock, True, log, lock))
client_transport.local_version = 'SSH-2.0-OpenSSH_9.6 test_files_client'
client_transport.connect(username='jane', password='p4ssw0rd')
channel = client_transport.open_session()
channel.exec_command('id')  # returns once the server accepted the request; the server side answers from here
handler.exec_channel.sendall(b'uid=1000(jane) gid=1000(jane) groups=1000(jane)\n')
handler.exec_channel.send_exit_status(0)
handler.exec_channel.close()
output = channel.makefile().read()
if not output.startswith(b'uid=1000(jane)') or channel.recv_exit_status() != 0:
    raise RuntimeError(f'ssh exec failed: {output!r}')
channel.close()
client_transport.close()
time.sleep(0.2)
server_transport.close()

# TCP session from the recorded byte stream
packets, seq = [], {True: 1000, False: 5000}
packets.append(frame(True) / TCP(sport=50022, dport=22, flags='S', seq=seq[True] - 1))
packets.append(frame(False) / TCP(sport=22, dport=50022, flags='SA', seq=seq[False] - 1, ack=seq[True]))
packets.append(frame(True) / TCP(sport=50022, dport=22, flags='A', seq=seq[True], ack=seq[False]))
for from_client, data in log:
    for offset in range(0, len(data), 1400):
        chunk = data[offset:offset + 1400]
        sport, dport = (50022, 22) if from_client else (22, 50022)
        packets.append(frame(from_client) / TCP(sport=sport, dport=dport, flags='PA', seq=seq[from_client], ack=seq[not from_client]) / chunk)
        seq[from_client] += len(chunk)
packets.append(frame(True) / TCP(sport=50022, dport=22, flags='FA', seq=seq[True], ack=seq[False]))
packets.append(frame(False) / TCP(sport=22, dport=50022, flags='FA', seq=seq[False], ack=seq[True] + 1))
packets.append(frame(True) / TCP(sport=50022, dport=22, flags='A', seq=seq[True] + 1, ack=seq[False] + 1))
wrpcap(str(pcap_dir / 'ssh_password_login_exec.pcap'), timed(packets))
