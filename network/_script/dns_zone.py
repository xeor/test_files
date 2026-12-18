#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["dnspython", "cryptography"]
# ///
# BIND zone files: a forward zone with many record types, its reverse zone, a DNSSEC-signed copy (Ed25519, fixed key and
# validity so the file is reproducible) and broken zones.
import hashlib
from datetime import datetime, timezone
from pathlib import Path

import dns.dnssec
import dns.name
import dns.rdatatype
import dns.zone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

dns_dir = Path(__file__).resolve().parent.parent / 'dns'
dns_dir.mkdir(exist_ok=True)
LONG_TXT = 'v=DKIM1; k=rsa; p=' + 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'x' * 300 + 'IDAQAB'
long_txt = ' '.join(f'"{LONG_TXT[i:i + 200]}"' for i in range(0, len(LONG_TXT), 200))

ZONE = f'''; test-files.example, BIND master file format
$ORIGIN test-files.example.
$TTL 3600
@           IN SOA  ns1.test-files.example. hostmaster.test-files.example. (
                    2013062401 ; serial
                    7200       ; refresh
                    3600       ; retry
                    1209600    ; expire
                    300 )      ; negative caching TTL
            IN NS     ns1
            IN NS     ns2.test-files.example.
            IN A      198.51.100.20
            IN AAAA   2001:db8::20
            IN MX     10 mail
            IN MX     20 mail-backup.example.net.
            IN TXT    "v=spf1 mx ip4:198.51.100.0/24 -all"
            IN CAA    0 issue "letsencrypt.org"
            IN CAA    0 iodef "mailto:security@test-files.example"
            IN HTTPS  1 . alpn="h3,h2" ipv4hint=198.51.100.20 ipv6hint=2001:db8::20
ns1         IN A      198.51.100.53
ns2         IN A      203.0.113.53
mail        IN A      198.51.100.25
www     300 IN CNAME  @
ftp         IN CNAME  www
*.apps      IN A      198.51.100.80
_dmarc      IN TXT    "v=DMARC1; p=reject; rua=mailto:dmarc@test-files.example"
selector1._domainkey IN TXT {long_txt}
_sip._tcp   IN SRV    10 60 5060 sip
_xmpp-server._tcp IN SRV 5 0 5269 xmpp
sip         IN A      198.51.100.60
xmpp        IN A      198.51.100.61
_443._tcp.www IN TLSA 3 1 1 {hashlib.sha256(b"test_files tlsa").hexdigest()}
ns1         IN SSHFP  4 2 {hashlib.sha256(b"test_files sshfp").hexdigest()}
@           IN NAPTR  100 10 "S" "SIP+D2U" "" _sip._udp
svc         IN SVCB   1 svc-backend alpn=h2 port=8443
svc-backend IN A      198.51.100.90
{'blåbærsyltetøy'.encode('idna').decode()} IN A 198.51.100.21 ; IDN: blåbærsyltetøy
mixed.CASE.Labels IN A 198.51.100.22
lo-ttl  0   IN A      198.51.100.23
'''
(dns_dir / 'test-files.example.zone').write_text(ZONE)

REVERSE = '''$ORIGIN 100.51.198.in-addr.arpa.
$TTL 3600
@   IN SOA ns1.test-files.example. hostmaster.test-files.example. 2013062401 7200 3600 1209600 300
    IN NS  ns1.test-files.example.
20  IN PTR test-files.example.
25  IN PTR mail.test-files.example.
53  IN PTR ns1.test-files.example.
'''
(dns_dir / '100.51.198.in-addr.arpa.zone').write_text(REVERSE)

# DNSSEC: one Ed25519 key as KSK+ZSK (flags 257), NSEC chain, signatures valid 2013-06-24 .. 2043-06-24
origin = dns.name.from_text('test-files.example.')
zone = dns.zone.from_text(ZONE, origin=origin, relativize=False)
private_key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b'test_files dnssec').digest())
dnskey = dns.dnssec.make_dnskey(private_key.public_key(), dns.dnssec.Algorithm.ED25519, flags=257)
inception = datetime(2013, 6, 24, tzinfo=timezone.utc)
expiration = datetime(2043, 6, 24, tzinfo=timezone.utc)
with zone.writer() as txn:
    dns.dnssec.sign_zone(zone, txn=txn, keys=[(private_key, dnskey)], add_dnskey=True, inception=inception, expiration=expiration,
                         lifetime=None, nsec3=None)
(dns_dir / 'test-files.example.signed.zone').write_text(zone.to_text(relativize=False))
(dns_dir / 'test-files.example.ds').write_text(dns.dnssec.make_ds(origin, dnskey, 'SHA256').to_text() + '\n')

# Broken zones
(dns_dir / 'broken_missing_soa.zone').write_text('$ORIGIN test-files.example.\n$TTL 3600\n@ IN NS ns1\nns1 IN A 198.51.100.53\n')
(dns_dir / 'broken_cname_and_other_data.zone').write_text(
    '$ORIGIN test-files.example.\n$TTL 3600\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 198.51.100.53\n'
    'www IN CNAME @\nwww IN A 198.51.100.20 ; not allowed next to a CNAME (RFC 1034 3.6.2)\n')
(dns_dir / 'broken_unbalanced_parentheses.zone').write_text(
    '$ORIGIN test-files.example.\n$TTL 3600\n@ IN SOA ns1 hostmaster ( 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 198.51.100.53\n')
