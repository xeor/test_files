#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy", "cryptography"]
# ///
# WPA2-PSK (SSID test-files, passphrase p4ssw0rd) on radiotap: beacon, open authentication, association, the 4-way handshake
# with real keys (PMK, PTK, MICs, GTK wrapped with the KEK, PMKID in message 1), then CCMP-encrypted ICMP echo both ways.
# Decrypt: tshark -r wpa2_psk_4way_handshake_ccmp.pcap -o wlan.enable_decryption:TRUE -o 'uat:80211_keys:"wpa-pwd","p4ssw0rd:test-files"'
# wpa2_psk_4way_handshake.hc22000: hashcat -m 22000 lines (PMKID WPA*01 and EAPOL M1+M2 WPA*02), checked against the keys here.
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from scapy.layers.dot11 import RadioTap
from scapy.layers.inet import ICMP, IP
from scapy.packet import Raw

from pcaplib import pcap_dir, write

SSID, PASSPHRASE = b'test-files', b'p4ssw0rd'
AP, STA, GATEWAY = bytes.fromhex('020000000a01'), bytes.fromhex('020000000a10'), bytes.fromhex('020000000a01')
ANONCE = hashlib.sha256(b'test-files anonce').digest()
SNONCE = hashlib.sha256(b'test-files snonce').digest()
GTK = hashlib.sha256(b'test-files gtk').digest()[:16]
RSN_IE = bytes.fromhex('30140100000fac040100000fac040100000fac020000')  # CCMP pairwise and group, PSK AKM

PMK = hashlib.pbkdf2_hmac('sha1', PASSPHRASE, SSID, 4096, 32)
PMKID = hmac.new(PMK, b'PMK Name' + AP + STA, hashlib.sha1).digest()[:16]


def prf512(key, label, data):
    return b''.join(hmac.new(key, label + b'\0' + data + bytes([i]), hashlib.sha1).digest() for i in range(4))[:64]


PTK = prf512(PMK, b'Pairwise key expansion', min(AP, STA) + max(AP, STA) + min(ANONCE, SNONCE) + max(ANONCE, SNONCE))
KCK, KEK, TK = PTK[:16], PTK[16:32], PTK[32:48]


def mac80211(fc0, flags, addr1, addr2, addr3, sequence, body=b''):
    return struct.pack('<BBH', fc0, flags, 0x013A if fc0 != 0x80 else 0) + addr1 + addr2 + addr3 + struct.pack('<H', sequence << 4) + body


def element(number, value):
    return bytes([number, len(value)]) + value


CAPABILITY = struct.pack('<H', 0x0411)  # ESS, short preamble, privacy
RATES = element(1, bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24]))


def eapol_key(info, replay, nonce, key_data=b'', mic=bytes(16)):
    body = struct.pack('>BHH', 2, info, 16) + struct.pack('>Q', replay) + nonce + bytes(16) + bytes(8) + bytes(8) + mic + struct.pack('>H', len(key_data)) + key_data
    return struct.pack('>BBH', 2, 3, len(body)) + body


def with_mic(frame):
    mic = hmac.new(KCK, frame, hashlib.sha1).digest()[:16]
    return frame[:81] + mic + frame[97:]  # MIC at offset 4 + 77


def llc(ethertype, payload):
    return bytes.fromhex('aaaa03000000') + struct.pack('>H', ethertype) + payload


def handshake():
    message1 = eapol_key(0x008A, 1, ANONCE, element(0xDD, bytes.fromhex('000fac04') + PMKID))
    message2 = with_mic(eapol_key(0x010A, 1, SNONCE, RSN_IE))
    gtk_kde = element(0xDD, bytes.fromhex('000fac01') + bytes([0x01, 0x00]) + GTK)
    plain = RSN_IE + gtk_kde
    plain += b'\xdd' + bytes(-(len(plain) + 1) % 8) if len(plain) % 8 else b''
    message3 = with_mic(eapol_key(0x13CA, 2, ANONCE, aes_key_wrap(KEK, plain)))
    message4 = with_mic(eapol_key(0x030A, 2, bytes(32)))
    return message1, message2, message3, message4


def ccmp(fc_flags, addr1, addr2, addr3, sequence, packet_number, plaintext):
    header = mac80211(0x08, fc_flags | 0x40, addr1, addr2, addr3, sequence)
    pn = packet_number.to_bytes(6, 'big')
    ccmp_header = bytes([pn[5], pn[4], 0, 0x20, pn[3], pn[2], pn[1], pn[0]])  # ExtIV, key id 0
    nonce = bytes([0]) + addr2 + pn
    aad = bytes([header[0] & 0x8F, (header[1] & 0xC7) | 0x40]) + addr1 + addr2 + addr3 + struct.pack('<H', 0)
    return header + ccmp_header + AESCCM(TK, tag_length=8).encrypt(nonce, plaintext, aad)


def radiotap(frame):
    return RadioTap(present='Flags+Rate+Channel+dBm_AntSignal', Flags=0, Rate=12, ChannelFrequency=2437, ChannelFlags='OFDM+2GHz', dBm_AntSignal=-40) / Raw(frame)


def hashcat_lines(message2):
    eapol_zero_mic = message2[:81] + bytes(16) + message2[97:]
    mic = message2[81:97]
    return (f'WPA*01*{PMKID.hex()}*{AP.hex()}*{STA.hex()}*{SSID.hex()}***\n'
            f'WPA*02*{mic.hex()}*{AP.hex()}*{STA.hex()}*{SSID.hex()}*{ANONCE.hex()}*{eapol_zero_mic.hex()}*00\n')


def check_hashcat(lines):
    """Recompute PMKID and the M2 MIC from the 22000 fields with the passphrase, as hashcat does."""
    for line in lines.splitlines():
        fields = line.split('*')
        ap, sta, essid = (bytes.fromhex(f) for f in fields[3:6])
        pmk = hashlib.pbkdf2_hmac('sha1', PASSPHRASE, essid, 4096, 32)
        if fields[1] == '01':
            assert hmac.new(pmk, b'PMK Name' + ap + sta, hashlib.sha1).digest()[:16].hex() == fields[2]
        else:
            anonce, eapol = bytes.fromhex(fields[6]), bytes.fromhex(fields[7])
            snonce = eapol[17:49]
            ptk = prf512(pmk, b'Pairwise key expansion', min(ap, sta) + max(ap, sta) + min(anonce, snonce) + max(anonce, snonce))
            assert hmac.new(ptk[:16], eapol, hashlib.sha1).digest()[:16].hex() == fields[2]


if __name__ == '__main__':
    beacon = mac80211(0x80, 0, b'\xff' * 6, AP, AP, 1, bytes(8) + struct.pack('<H', 100) + CAPABILITY + element(0, SSID) + RATES + element(3, b'\x06') + RSN_IE)
    auth_request = mac80211(0xB0, 0, AP, STA, AP, 2, struct.pack('<HHH', 0, 1, 0))
    auth_response = mac80211(0xB0, 0, STA, AP, AP, 3, struct.pack('<HHH', 0, 2, 0))
    assoc_request = mac80211(0x00, 0, AP, STA, AP, 4, CAPABILITY + struct.pack('<H', 10) + element(0, SSID) + RATES + RSN_IE)
    assoc_response = mac80211(0x10, 0, STA, AP, AP, 5, CAPABILITY + struct.pack('<HH', 0, 0xC001) + RATES)
    m1, m2, m3, m4 = handshake()
    from_ap = lambda sequence, payload: mac80211(0x08, 0x02, STA, AP, AP, sequence, llc(0x888E, payload))  # noqa: E731
    to_ap = lambda sequence, payload: mac80211(0x08, 0x01, AP, STA, AP, sequence, llc(0x888E, payload))  # noqa: E731
    echo = bytes(IP(src='192.168.10.10', dst='192.168.10.1') / ICMP(type=8, id=1, seq=1) / b'test-files wpa2')
    reply = bytes(IP(src='192.168.10.1', dst='192.168.10.10') / ICMP(type=0, id=1, seq=1) / b'test-files wpa2')
    frames = [beacon, auth_request, auth_response, assoc_request, assoc_response, from_ap(6, m1), to_ap(7, m2), from_ap(8, m3), to_ap(9, m4),
              ccmp(0x01, AP, STA, GATEWAY, 10, 1, llc(0x0800, echo)), ccmp(0x02, STA, AP, GATEWAY, 11, 1, llc(0x0800, reply))]
    write('wpa2_psk_4way_handshake_ccmp.pcap', [radiotap(frame) for frame in frames], gap=0.01)
    lines = hashcat_lines(m2)
    check_hashcat(lines)
    (pcap_dir / 'wpa2_psk_4way_handshake.hc22000').write_text(lines)
    print(f'PMK {PMK.hex()}\nPTK KCK {KCK.hex()} KEK {KEK.hex()} TK {TK.hex()}\n{lines}', end='')
