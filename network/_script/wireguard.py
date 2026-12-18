#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy", "cryptography"]
# ///
# WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) handshake and an ICMP ping through the tunnel, fixed keys.
# Decrypt: tshark -r wireguard_handshake_ping.pcap -o wg.keylog_file:wireguard_keylog.txt
import base64
import hashlib
import hmac
import struct
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from scapy.layers.inet import ICMP, IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

pcap_dir = Path(__file__).resolve().parent.parent / 'pcap'
START = 1372075200
CONSTRUCTION = b'Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s'
IDENTIFIER = b'WireGuard v1 zx2c4 Jason@zx2c4.com'
LABEL_MAC1 = b'mac1----'
PSK = bytes(32)


def HASH(data):
    return hashlib.blake2s(data).digest()


def MAC(key, data):
    return hashlib.blake2s(data, digest_size=16, key=key).digest()


def HMAC(key, data):
    return hmac.new(key, data, hashlib.blake2s).digest()


def KDF(key, data, n):
    t0 = HMAC(key, data)
    out, previous = [], b''
    for i in range(1, n + 1):
        previous = HMAC(t0, previous + bytes([i]))
        out.append(previous)
    return out


def AEAD(key, counter, plaintext, auth):
    return ChaCha20Poly1305(key).encrypt(b'\0' * 4 + struct.pack('<Q', counter), plaintext, auth)


def private(seed):
    return X25519PrivateKey.from_private_bytes(hashlib.sha256(b'test_files wireguard ' + seed).digest())


def public_bytes(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def DH(private_key, public):
    return private_key.exchange(X25519PublicKey.from_public_bytes(public))


def tai64n(seconds, nanoseconds=0):
    return struct.pack('>QI', 0x400000000000000A + seconds, nanoseconds)


initiator_static, responder_static = private(b'initiator static'), private(b'responder static')
initiator_ephemeral, responder_ephemeral = private(b'initiator ephemeral'), private(b'responder ephemeral')
S_i_pub, S_r_pub = public_bytes(initiator_static), public_bytes(responder_static)
E_i_pub, E_r_pub = public_bytes(initiator_ephemeral), public_bytes(responder_ephemeral)
SENDER_I, SENDER_R = 0x13062401, 0x13062402

# Handshake initiation
C = HASH(CONSTRUCTION)
H = HASH(HASH(C + IDENTIFIER) + S_r_pub)
H = HASH(H + E_i_pub)
C = KDF(C, E_i_pub, 1)[0]
C, k = KDF(C, DH(initiator_ephemeral, S_r_pub), 2)
encrypted_static = AEAD(k, 0, S_i_pub, H)
H = HASH(H + encrypted_static)
C, k = KDF(C, DH(initiator_static, S_r_pub), 2)
encrypted_timestamp = AEAD(k, 0, tai64n(START), H)
H = HASH(H + encrypted_timestamp)
initiation = struct.pack('<B3xI', 1, SENDER_I) + E_i_pub + encrypted_static + encrypted_timestamp
initiation += MAC(HASH(LABEL_MAC1 + S_r_pub), initiation) + bytes(16)

# Handshake response
H = HASH(H + E_r_pub)
C = KDF(C, E_r_pub, 1)[0]
C = KDF(C, DH(responder_ephemeral, E_i_pub), 1)[0]
C = KDF(C, DH(responder_ephemeral, S_i_pub), 1)[0]
C, tau, k = KDF(C, PSK, 3)
H = HASH(H + tau)
encrypted_nothing = AEAD(k, 0, b'', H)
H = HASH(H + encrypted_nothing)
response = struct.pack('<B3xII', 2, SENDER_R, SENDER_I) + E_r_pub + encrypted_nothing
response += MAC(HASH(LABEL_MAC1 + S_i_pub), response) + bytes(16)

# Transport data: initiator sends with T_send_i, responder with T_send_r
T_send_i, T_send_r = KDF(C, b'', 2)


def transport(receiver, key, counter, inner):
    plaintext = bytes(inner)
    plaintext += b'\0' * (-len(plaintext) % 16)
    return struct.pack('<B3xIQ', 4, receiver, counter) + AEAD(key, counter, plaintext, b'')


ping = IP(src='10.13.6.2', dst='10.13.6.1') / ICMP(id=1, seq=1) / b'test_files through wireguard'
pong = IP(src='10.13.6.1', dst='10.13.6.2') / ICMP(type=0, id=1, seq=1) / b'test_files through wireguard'
messages = [(True, initiation), (False, response), (True, transport(SENDER_R, T_send_i, 0, ping)),
            (False, transport(SENDER_I, T_send_r, 0, pong)), (True, transport(SENDER_R, T_send_i, 1, b''))]  # last: keepalive

PEER_I, PEER_R = ('192.0.2.10', 51820, '02:00:00:00:00:10'), ('198.51.100.20', 51820, '02:00:00:00:00:20')
packets = []
for index, (from_initiator, payload) in enumerate(messages):
    src, dst = (PEER_I, PEER_R) if from_initiator else (PEER_R, PEER_I)
    packet = Ether(src=src[2], dst=dst[2]) / IP(src=src[0], dst=dst[0]) / UDP(sport=src[1], dport=dst[1]) / payload
    packet.time = START + index * 0.001
    packets.append(packet)
wrpcap(str(pcap_dir / 'wireguard_handshake_ping.pcap'), packets)


def b64_private(key):
    return base64.b64encode(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode()


(pcap_dir / 'wireguard_keylog.txt').write_text(
    f'LOCAL_STATIC_PRIVATE_KEY = {b64_private(initiator_static)}\n'
    f'REMOTE_STATIC_PUBLIC_KEY = {base64.b64encode(S_r_pub).decode()}\n'
    f'LOCAL_EPHEMERAL_PRIVATE_KEY = {b64_private(initiator_ephemeral)}\n'
    f'PRESHARED_KEY = {base64.b64encode(PSK).decode()}\n')
