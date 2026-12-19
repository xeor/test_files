#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography"]
# ///
# VPN configs with real-looking but test-only secrets. WireGuard X25519 keys derived from fixed seeds;
# OpenVPN inline CA/cert/key from crypto/certificate/chain, tls-crypt key and auth-user-pass p4ssw0rd;
# strongSwan swanctl.conf with certificate, PSK and EAP secrets.
import base64
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

out = Path(__file__).resolve().parent.parent
chain = out.parent / 'certificate' / 'chain'
PASSWORD = 'p4ssw0rd'
DOMAIN = 'test-files.example'


def seed(label, size=32):
    data = b''
    while len(data) < size:
        data += hashlib.sha256(f'test-files vpn {label} {len(data)}'.encode()).digest()
    return data[:size]


def wg_keypair(label):
    key = X25519PrivateKey.from_private_bytes(seed(label))
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(seed(label)).decode(), base64.b64encode(raw).decode()


def wireguard():
    server, laptop, phone = wg_keypair('wg server'), wg_keypair('wg laptop'), wg_keypair('wg phone')
    psk = base64.b64encode(seed('wg psk')).decode()
    (out / 'wireguard_wg0_server.conf').write_text(f'''[Interface]
Address = 10.66.0.1/24, fd66::1/64
ListenPort = 51820
PrivateKey = {server[0]}
PostUp = echo test-files-code-execution
PostDown = echo test-files-code-execution
SaveConfig = false

# laptop
[Peer]
PublicKey = {laptop[1]}
PresharedKey = {psk}
AllowedIPs = 10.66.0.2/32, fd66::2/128

# phone
[Peer]
PublicKey = {phone[1]}
AllowedIPs = 10.66.0.3/32
''')
    (out / 'wireguard_laptop_client.conf').write_text(f'''[Interface]
PrivateKey = {laptop[0]}
Address = 10.66.0.2/32, fd66::2/128
DNS = 10.66.0.1, {DOMAIN}
MTU = 1420

[Peer]
PublicKey = {server[1]}
PresharedKey = {psk}
Endpoint = vpn.{DOMAIN}:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
''')


def openvpn():
    static = seed('ovpn tls-crypt', 256).hex()
    static_key = '\n'.join(static[i:i + 32] for i in range(0, len(static), 32))
    ca = (chain / 'root_ca_cert.pem').read_text() + (chain / 'intermediate_ca_cert.pem').read_text()
    (out / 'openvpn_client_inline.ovpn').write_text(f'''client
dev tun
proto udp
remote vpn.{DOMAIN} 1194
remote 192.0.2.10 443 tcp
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name {DOMAIN} name
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA256
verb 3
script-security 2
up "/bin/echo test-files-code-execution"
<ca>
{ca.strip()}
</ca>
<cert>
{(chain / 'leaf_cert.pem').read_text().strip()}
</cert>
<key>
{(chain / 'leaf_key.pem').read_text().strip()}
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
{static_key}
-----END OpenVPN Static key V1-----
</tls-crypt>
<auth-user-pass>
jane
{PASSWORD}
</auth-user-pass>
''')


def strongswan():
    psk = base64.b64encode(seed('ipsec psk')).decode()
    (out / 'strongswan_swanctl.conf').write_text(f'''connections {{
    site-to-site {{
        version = 2
        local_addrs = 192.0.2.1
        remote_addrs = 198.51.100.1
        proposals = aes256gcm16-prfsha384-ecp384
        local {{
            auth = psk
            id = gw1.{DOMAIN}
        }}
        remote {{
            auth = psk
            id = gw2.{DOMAIN}
        }}
        children {{
            net {{
                local_ts = 10.1.0.0/16
                remote_ts = 10.2.0.0/16
                esp_proposals = aes256gcm16-ecp384
                start_action = trap
            }}
        }}
    }}
    roadwarrior {{
        version = 2
        pools = rw-pool
        send_certreq = no
        local {{
            auth = pubkey
            certs = leaf_cert.pem
            id = {DOMAIN}
        }}
        remote {{
            auth = eap-mschapv2
            eap_id = %any
        }}
        children {{
            rw {{
                local_ts = 0.0.0.0/0
                updown = /bin/echo test-files-code-execution
            }}
        }}
    }}
    legacy-ikev1-aggressive {{
        version = 1
        aggressive = yes
        remote_addrs = %any
        proposals = 3des-sha1-modp1024
        local {{
            auth = psk
        }}
        remote {{
            auth = psk
        }}
        children {{
            legacy {{
                esp_proposals = 3des-sha1
            }}
        }}
    }}
}}

pools {{
    rw-pool {{
        addrs = 10.3.0.0/24
        dns = 10.3.0.1
    }}
}}

secrets {{
    ike-site {{
        id-1 = gw1.{DOMAIN}
        id-2 = gw2.{DOMAIN}
        secret = 0s{psk}
    }}
    ike-legacy {{
        secret = "{PASSWORD}"
    }}
    eap-jane {{
        id = jane
        secret = "{PASSWORD}"
    }}
    private-leaf {{
        file = leaf_key.pem
    }}
}}
''')


def main():
    wireguard()
    openvpn()
    strongswan()


if __name__ == '__main__':
    main()
