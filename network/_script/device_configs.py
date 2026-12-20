#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# ///
# Device and host network configs in config/, every secret is p4ssw0rd (or noted in expected.json with its hashcat mode):
# Cisco IOS (type 7, 5, 8, 9; SNMP communities, TACACS+ and BGP keys), Junos (set and curly: $1$, $6$, $9$), nftables and
# iptables-save rulesets (tight and open), wpa_supplicant.conf (PSK plain and hashed, PEAP, hash:NT, SAE), NetworkManager
# keyfiles (WPA-PSK, 802.1X PEAP). Encoders are checked against published vectors (hashcat examples, a known type 7 string).
import base64
import hashlib
import json
import struct
import subprocess
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'config'
PASSWORD = 'p4ssw0rd'

# --- Cisco

TYPE7_KEY = 'dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87'
STD_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
CISCO_B64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'


def type7(plain, salt=2):
    return f'{salt:02d}' + ''.join(f'{ord(c) ^ ord(TYPE7_KEY[(salt + i) % len(TYPE7_KEY)]):02X}' for i, c in enumerate(plain))


def type7_decode(value):
    salt = int(value[:2])
    return ''.join(chr(int(value[2 + 2 * i:4 + 2 * i], 16) ^ ord(TYPE7_KEY[(salt + i) % len(TYPE7_KEY)])) for i in range(len(value[2:]) // 2))


def cisco_b64(raw):
    return base64.b64encode(raw).decode().rstrip('=').translate(str.maketrans(STD_B64, CISCO_B64))


def type8(plain, salt):
    return f'$8${salt}${cisco_b64(hashlib.pbkdf2_hmac("sha256", plain.encode(), salt.encode(), 20000))}'


def type9(plain, salt):
    return f'$9${salt}${cisco_b64(hashlib.scrypt(plain.encode(), salt=salt.encode(), n=16384, r=1, p=1, dklen=32))}'


def crypt(algorithm, plain, salt):
    """md5crypt (-1) and sha512crypt (-6) through openssl passwd; Python 3.13 has no crypt module."""
    return subprocess.run(['openssl', 'passwd', algorithm, '-salt', salt, plain], capture_output=True, text=True, check=True).stdout.strip()


def check_vectors():
    assert type7_decode('0822455D0A16') == 'cisco'  # widely published type 7 example
    assert type8('hashcat', 'TnGX/fE4KGHOVU') == '$8$TnGX/fE4KGHOVU$pEhnEvxrvaynpi8j4f.EMHr6M.FzU8xnZnBr/tJdFWk'  # hashcat -m 9200 example
    assert type9('hashcat', '2MJBozw/9R3UsU') == '$9$2MJBozw/9R3UsU$2lFhcKvpghcyw8deP25GOfyZaagyUOGBymkryvOdfo6'  # hashcat -m 9300 example
    assert junos_decode(junos9(PASSWORD, 'Q', 'zF3')) == PASSWORD
    assert md4(b'abc') == 'a448017aaf21d8525fc10ae87aa6729d'  # RFC 1320 test suite
    assert nt_hash('password') == '8846f7eaee8fb117ad06bdd830b7586c'


# --- Junos $9$ (Crypt::Juniper)

FAMILY = ['QzF3n6/9CAtpu0O', 'B1IREhcSyrleKvMW8LXx', '7N-dVbwsY2g4oaJZGUDj', 'iHkq.mPf5T']
EXTRA = {c: 3 - index for index, family in enumerate(FAMILY) for c in family}
ALPHABET = ''.join(FAMILY)
ENCODING = [[1, 4, 32], [1, 16, 32], [1, 8, 32], [1, 64], [1, 32], [1, 4, 16, 128], [1, 32, 64]]


def junos9(plain, salt, extra):
    assert len(extra) == EXTRA[salt]
    crypt_text, previous = '$9$' + salt + extra, salt
    for position, char in enumerate(plain):
        value, gaps = ord(char), []
        for modulus in reversed(ENCODING[position % len(ENCODING)]):
            gaps.insert(0, value // modulus)
            value %= modulus
        for gap in gaps:
            previous = ALPHABET[(gap + ALPHABET.index(previous) + 1) % len(ALPHABET)]
            crypt_text += previous
    return crypt_text


def junos_decode(value):
    chars = value[3:]
    first, chars = chars[0], chars[1 + EXTRA[chars[0]]:]
    previous, plain = first, ''
    while chars:
        decode = ENCODING[len(plain) % len(ENCODING)]
        nibble, chars = chars[:len(decode)], chars[len(decode):]
        total = 0
        for char, multiplier in zip(nibble, decode):
            total += ((ALPHABET.index(char) - ALPHABET.index(previous)) % len(ALPHABET) - 1) * multiplier
            previous = char
        plain += chr(total % 256)
    return plain


# --- configs

def cisco_ios(secrets):
    enable9, admin5, user8 = type9(PASSWORD, 'tfEnableSalt01'), crypt('-1', PASSWORD, 'tfsalt01'), type8(PASSWORD, 'tfUserSalt0001')
    backup7, ntp7, tacacs7, bgp7 = type7(PASSWORD, 2), type7('ntp-k3y', 5), type7('tacacs-k3y', 9), type7('bgp-k3y', 12)
    secrets.update({'enable secret 9': (enable9, PASSWORD, 9300), 'username admin secret 5': (admin5, PASSWORD, 500),
                    'username ops secret 8': (user8, PASSWORD, 9200), 'username backup password 7': (backup7, PASSWORD, 'reversible'),
                    'ntp authentication-key 7': (ntp7, 'ntp-k3y', 'reversible'), 'tacacs-server key 7': (tacacs7, 'tacacs-k3y', 'reversible'),
                    'bgp neighbor password 7': (bgp7, 'bgp-k3y', 'reversible'), 'snmp-server community RO': ('public', 'public', 'cleartext'),
                    'snmp-server community RW': ('pr1vate-rw', 'pr1vate-rw', 'cleartext')})
    return f'''!
! Last configuration change at 12:00:00 UTC Mon Jun 24 2013 by admin
version 15.9
service timestamps log datetime msec
service password-encryption
!
hostname rtr1
!
enable secret 9 {enable9}
!
username admin privilege 15 secret 5 {admin5}
username ops privilege 5 secret 8 {user8}
username backup privilege 1 password 7 {backup7}
!
aaa new-model
aaa authentication login default group tacacs+ local
!
ip domain name test-files.example
ip ssh version 2
no ip http server
ip http secure-server
!
interface GigabitEthernet0/0
 description uplink to 198.51.100.1
 ip address 198.51.100.2 255.255.255.252
 ip access-group EDGE-IN in
!
interface GigabitEthernet0/1
 description LAN
 ip address 192.0.2.1 255.255.255.0
!
router bgp 64500
 neighbor 198.51.100.1 remote-as 64501
 neighbor 198.51.100.1 password 7 {bgp7}
 network 192.0.2.0 mask 255.255.255.0
!
ip access-list extended EDGE-IN
 permit tcp any host 192.0.2.20 eq 443
 permit tcp 203.0.113.0 0.0.0.255 any eq 22
 deny   ip any any log
!
snmp-server community public RO
snmp-server community pr1vate-rw RW
snmp-server host 192.0.2.50 version 2c public
!
tacacs-server host 192.0.2.40 key 7 {tacacs7}
ntp authentication-key 1 md5 {ntp7} 7
ntp authenticate
ntp server 192.0.2.123 key 1
!
line con 0
 exec-timeout 5 0
line vty 0 4
 transport input telnet ssh
 password 7 {backup7}
!
end
'''


def junos(secrets):
    root6, admin1 = crypt('-6', PASSWORD, 'testfilessalt01'), crypt('-1', PASSWORD, 'tfjunos1')
    radius9, bgp9, ospf9, snmp = junos9('radius-k3y', 'Q', 'zF3'), junos9('bgp-k3y', 'B', 'IR'), junos9('ospf-k3y', '7', 'N'), 'snmp-c0mmunity'
    secrets.update({'root-authentication encrypted-password ($6$)': (root6, PASSWORD, 1800), 'login user admin ($1$)': (admin1, PASSWORD, 500),
                    'radius-server secret ($9$)': (radius9, 'radius-k3y', 'reversible'), 'bgp authentication-key ($9$)': (bgp9, 'bgp-k3y', 'reversible'),
                    'ospf md5 key ($9$)': (ospf9, 'ospf-k3y', 'reversible'), 'snmp community': (snmp, snmp, 'cleartext')})
    curly = f'''## Last commit: 2013-06-24 12:00:00 UTC by admin
version 21.4R3;
system {{
    host-name fw1;
    root-authentication {{
        encrypted-password "{root6}"; ## SECRET-DATA
    }}
    login {{
        user admin {{
            uid 2000;
            class super-user;
            authentication {{
                encrypted-password "{admin1}"; ## SECRET-DATA
            }}
        }}
    }}
    radius-server {{
        192.0.2.40 secret "{radius9}"; ## SECRET-DATA
    }}
    services {{
        ssh {{
            root-login deny;
        }}
        netconf {{
            ssh;
        }}
    }}
}}
interfaces {{
    ge-0/0/0 {{
        unit 0 {{
            family inet {{
                address 198.51.100.2/30;
            }}
        }}
    }}
}}
protocols {{
    bgp {{
        group upstream {{
            type external;
            peer-as 64501;
            authentication-key "{bgp9}"; ## SECRET-DATA
            neighbor 198.51.100.1;
        }}
    }}
    ospf {{
        area 0.0.0.0 {{
            interface ge-0/0/1.0 {{
                authentication {{
                    md5 1 key "{ospf9}"; ## SECRET-DATA
                }}
            }}
        }}
    }}
}}
snmp {{
    community "{snmp}" {{
        authorization read-only;
    }}
}}
routing-options {{
    autonomous-system 64500;
}}
'''
    set_form = '\n'.join([
        'set version 21.4R3', 'set system host-name fw1', f'set system root-authentication encrypted-password "{root6}"',
        'set system login user admin uid 2000', 'set system login user admin class super-user',
        f'set system login user admin authentication encrypted-password "{admin1}"', f'set system radius-server 192.0.2.40 secret "{radius9}"',
        'set system services ssh root-login deny', 'set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/30',
        'set protocols bgp group upstream type external', 'set protocols bgp group upstream peer-as 64501',
        f'set protocols bgp group upstream authentication-key "{bgp9}"', 'set protocols bgp group upstream neighbor 198.51.100.1',
        f'set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 authentication md5 1 key "{ospf9}"',
        f'set snmp community "{snmp}" authorization read-only', 'set routing-options autonomous-system 64500']) + '\n'
    return curly, set_form


NFT_TIGHT = '''#!/usr/sbin/nft -f
flush ruleset

table inet filter {
    set mgmt {
        type ipv4_addr
        flags interval
        elements = { 192.0.2.0/24 }
    }

    chain input {
        type filter hook input priority filter; policy drop;
        ct state invalid drop
        ct state established,related accept
        iif "lo" accept
        ip saddr @mgmt tcp dport 22 ct state new limit rate 10/minute accept
        tcp dport { 80, 443 } accept
        udp dport 443 accept
        icmp type echo-request limit rate 5/second accept
        icmpv6 type { echo-request, nd-neighbor-solicit, nd-router-advert, nd-neighbor-advert } accept
        log prefix "nft input drop: " level info limit rate 1/second
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
    }

    chain output {
        type filter hook output priority filter; policy accept;
    }
}

table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth0" ip saddr 10.0.0.0/8 masquerade
    }
}
'''

NFT_OPEN = '''#!/usr/sbin/nft -f
# Everything allowed: policy accept, a catch-all accept, forwarding open, SSH/DB/Docker API reachable from anywhere.
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport { 22, 2375, 3306, 5432, 6379, 9200 } accept
        accept
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
    }

    chain output {
        type filter hook output priority filter; policy accept;
    }
}
'''

IPTABLES_TIGHT = '''# Generated by iptables-save v1.8.11 (nf_tables) on Mon Jun 24 12:00:00 2013
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:LOGDROP - [0:0]
-A INPUT -m conntrack --ctstate INVALID -j DROP
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m limit --limit 10/min -j ACCEPT
-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
-A INPUT -p icmp -m icmp --icmp-type 8 -m limit --limit 5/sec -j ACCEPT
-A INPUT -j LOGDROP
-A LOGDROP -m limit --limit 1/sec -j LOG --log-prefix "iptables input drop: "
-A LOGDROP -j DROP
COMMIT
# Completed on Mon Jun 24 12:00:00 2013
# Generated by iptables-save v1.8.11 (nf_tables) on Mon Jun 24 12:00:00 2013
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A POSTROUTING -s 10.0.0.0/8 -o eth0 -j MASQUERADE
COMMIT
# Completed on Mon Jun 24 12:00:00 2013
'''

IPTABLES_OPEN = '''# Generated by iptables-save v1.8.11 (nf_tables) on Mon Jun 24 12:00:00 2013
*filter
:INPUT ACCEPT [1024:65536]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [2048:131072]
-A INPUT -p tcp -m multiport --dports 22,2375,3306,5432,6379,9200 -j ACCEPT
-A INPUT -j ACCEPT
-A FORWARD -j ACCEPT
COMMIT
# Completed on Mon Jun 24 12:00:00 2013
'''


def md4(data):
    """RFC 1320; OpenSSL 3+ builds usually drop MD4 from hashlib."""
    mask = 0xFFFFFFFF
    rotl = lambda x, n: ((x << n) | (x >> (32 - n))) & mask  # noqa: E731
    message = data + b'\x80' + bytes((55 - len(data)) % 64) + struct.pack('<Q', len(data) * 8)
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for offset in range(0, len(message), 64):
        x = struct.unpack('<16I', message[offset:offset + 64])
        a, b, c, d = state
        for i in range(16):
            k, s = i, (3, 7, 11, 19)[i % 4]
            a, b, c, d = d, rotl((a + ((b & c) | (~b & d)) + x[k]) & mask, s), b, c
        for i in range(16):
            k, s = (i % 4) * 4 + i // 4, (3, 5, 9, 13)[i % 4]
            a, b, c, d = d, rotl((a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5A827999) & mask, s), b, c
        for i in range(16):
            k, s = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[i], (3, 9, 11, 15)[i % 4]
            a, b, c, d = d, rotl((a + (b ^ c ^ d) + x[k] + 0x6ED9EBA1) & mask, s), b, c
        state = [(v + w) & mask for v, w in zip(state, (a, b, c, d))]
    return struct.pack('<4I', *state).hex()


def nt_hash(plain):
    return md4(plain.encode('utf-16-le'))


def wpa_supplicant(secrets):
    pmk = hashlib.pbkdf2_hmac('sha1', PASSWORD.encode(), b'test-files', 4096, 32).hex()
    nt = nt_hash(PASSWORD)
    secrets.update({'wpa_supplicant psk (ssid test-files)': (pmk, PASSWORD, 'PBKDF2(passphrase, ssid, 4096)'),
                    'wpa_supplicant password=hash: (NT hash)': (nt, PASSWORD, 1000)})
    nt_line = f'    password=hash:{nt}\n'
    return f'''ctrl_interface=DIR=/run/wpa_supplicant GROUP=netdev
update_config=1
country=NO

network={{
    ssid="test-files"
    psk="{PASSWORD}"
    key_mgmt=WPA-PSK
    priority=10
}}

network={{
    ssid="test-files-hashed"
    # wpa_passphrase test-files p4ssw0rd: the PMK for SSID "test-files" (copied, so it does not match this SSID)
    psk={pmk}
    key_mgmt=WPA-PSK
}}

network={{
    ssid="test-files-corp"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="jane@test-files.example"
    anonymous_identity="anonymous@test-files.example"
    password="{PASSWORD}"
    ca_cert="/etc/ssl/certs/test-files-root.pem"
    domain_suffix_match="radius.test-files.example"
    phase2="auth=MSCHAPV2"
}}

network={{
    ssid="test-files-corp-nt"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="jane@test-files.example"
{nt_line}    phase2="auth=MSCHAPV2"
}}

network={{
    ssid="test-files-wpa3"
    key_mgmt=SAE
    sae_password="{PASSWORD}"
    ieee80211w=2
}}

network={{
    ssid="test-files-guest"
    key_mgmt=NONE
}}
'''


NM_PSK = '''[connection]
id=test-files
uuid=1a2b3c4d-0000-4000-8000-000000000001
type=wifi
interface-name=wlan0
permissions=

[wifi]
mode=infrastructure
ssid=test-files

[wifi-security]
auth-alg=open
key-mgmt=wpa-psk
psk=p4ssw0rd

[ipv4]
method=auto

[ipv6]
addr-gen-mode=stable-privacy
method=auto

[proxy]
'''

NM_8021X = '''[connection]
id=test-files-corp
uuid=1a2b3c4d-0000-4000-8000-000000000002
type=wifi

[wifi]
mode=infrastructure
ssid=test-files-corp

[wifi-security]
key-mgmt=wpa-eap

[802-1x]
anonymous-identity=anonymous@test-files.example
ca-cert=/etc/ssl/certs/test-files-root.pem
domain-suffix-match=radius.test-files.example
eap=peap;
identity=jane@test-files.example
password=p4ssw0rd
phase2-auth=mschapv2

[ipv4]
method=auto

[ipv6]
method=auto
'''


if __name__ == '__main__':
    check_vectors()
    out.mkdir(exist_ok=True)
    secrets = {}
    files = {'cisco_ios_rtr1.cfg': cisco_ios(secrets)}
    curly, set_form = junos(secrets)
    files |= {'junos_fw1.conf': curly, 'junos_fw1_set.conf': set_form, 'nftables_tight.nft': NFT_TIGHT, 'nftables_open.nft': NFT_OPEN,
              'iptables_save_tight.rules': IPTABLES_TIGHT, 'iptables_save_open.rules': IPTABLES_OPEN, 'wpa_supplicant.conf': wpa_supplicant(secrets),
              'networkmanager/test-files.nmconnection': NM_PSK, 'networkmanager/test-files-corp.nmconnection': NM_8021X}
    for name, text in files.items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        (out / name).write_text(text)
    for label, (value, plain, mode) in secrets.items():
        if mode == 'reversible':
            assert (type7_decode(value) if not value.startswith('$9$') else junos_decode(value)) == plain, label
    expected = {'secrets': {label: {'value': value, 'plaintext': plain, 'hashcat mode or kind': mode} for label, (value, plain, mode) in secrets.items()},
                'checked vectors': ['type 7 0822455D0A16 = cisco', 'hashcat 9200 and 9300 examples', 'Junos $9$ round trip']}
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print(json.dumps(expected, indent=1))
