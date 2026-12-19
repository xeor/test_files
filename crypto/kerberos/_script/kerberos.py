#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["scapy", "cryptography"]
# ///
# Kerberos files for the principals in network/pcap/kerberos_preauth_kerberoasting_asreproasting.pcap
# (realm TEST-FILES.EXAMPLE, password p4ssw0rd, krbtgt password krbtgt-test_files):
# keytab (MIT/Heimdal v0x502) with all keys, ccache v4 for jane holding the TGT and the MSSQLSvc ticket
# taken from the capture (session keys decrypted from the AS-REP and TGS-REP), krb5.conf.
import struct
import warnings
from pathlib import Path

from scapy.layers.kerberos import EncASRepPart, EncTGSRepPart, Kerberos, KRB_AS_REP, KRB_TGS_REP
from scapy.libs.rfc3961 import EncryptionType, Key
from scapy.utils import rdpcap

out = Path(__file__).resolve().parent.parent
pcap = out.parent.parent / 'network' / 'pcap' / 'kerberos_preauth_kerberoasting_asreproasting.pcap'
REALM = 'TEST-FILES.EXAMPLE'
TIMESTAMP = 1372032000
AES256, AES128, RC4 = (EncryptionType.AES256_CTS_HMAC_SHA1_96, EncryptionType.AES128_CTS_HMAC_SHA1_96,
                       EncryptionType.RC4_HMAC)
NT_PRINCIPAL, NT_SRV_INST = 1, 2
USAGE_AS_REP, USAGE_TGS_REP = 3, 8
SPN = ('MSSQLSvc', 'db.test-files.example:1433')
# (components, name type, kvno, password, salt principal, etypes)
KEYTAB = [(('jane',), NT_PRINCIPAL, 1, 'p4ssw0rd', 'jane', (AES256, AES128, RC4)),
          (('svc_sql',), NT_PRINCIPAL, 1, 'p4ssw0rd', 'svc_sql', (AES256, RC4)),
          (SPN, NT_SRV_INST, 1, 'p4ssw0rd', 'svc_sql', (AES256, RC4)),
          (('legacy_app',), NT_PRINCIPAL, 1, 'p4ssw0rd', 'legacy_app', (RC4,)),
          (('krbtgt', REALM), NT_SRV_INST, 2, 'krbtgt-test_files', 'krbtgt', (AES256,))]


def password_key(etype, password, salt_principal):
    with warnings.catch_warnings():  # scapy's RC4 import path is deprecated in cryptography
        warnings.simplefilter('ignore')
        return Key.string_to_key(etype, password.encode(), (REALM + salt_principal).encode())


def keytab():
    data = b'\x05\x02'
    for components, name_type, kvno, password, salt, etypes in KEYTAB:
        for etype in etypes:
            key = password_key(etype, password, salt)
            entry = struct.pack('>H', len(components)) + counted16(REALM.encode())
            entry += b''.join(counted16(c.encode()) for c in components)
            entry += struct.pack('>IIBH', name_type, TIMESTAMP, kvno, etype) + counted16(key.key) + struct.pack('>I', kvno)
            data += struct.pack('>i', len(entry)) + entry
    (out / 'test_files_example.keytab').write_bytes(data)


def counted16(value):
    return struct.pack('>H', len(value)) + value


def counted32(value):
    return struct.pack('>I', len(value)) + value


def cc_principal(name):
    components = [c.val for c in name.nameString]
    return (struct.pack('>II', name.nameType.val, len(components)) + counted32(REALM.encode())
            + b''.join(counted32(c) for c in components))


def epoch(value):
    return int(value.datetime.timestamp())


def credential(client, rep, part):
    flags = int.from_bytes(part.flags.val_readable.ljust(4, b'\0')[:4], 'big')
    times = [epoch(t) for t in (part.authtime, part.starttime, part.endtime, part.renewTill)]
    return (cc_principal(client) + cc_principal(part.sname) + struct.pack('>H', part.key.keytype.val)
            + counted32(part.key.keyvalue.val) + struct.pack('>4IBIII', *times, 0, flags, 0, 0)
            + counted32(bytes(rep.ticket)) + counted32(b''))


def ccache():
    replies = [p[Kerberos].root for p in rdpcap(str(pcap))]
    as_rep = next(r for r in replies if isinstance(r, KRB_AS_REP) and r.cname.nameString[0].val == b'jane')
    tgs_rep = next(r for r in replies if isinstance(r, KRB_TGS_REP))
    as_part = as_rep.encPart.decrypt(password_key(AES256, 'p4ssw0rd', 'jane'), key_usage_number=USAGE_AS_REP,
                                     cls=EncASRepPart)
    tgt_session = Key(as_part.key.keytype.val, key=as_part.key.keyvalue.val)
    tgs_part = tgs_rep.encPart.decrypt(tgt_session, key_usage_number=USAGE_TGS_REP, cls=EncTGSRepPart)
    header = struct.pack('>HHII', 1, 8, 0, 0)  # KDC time offset tag
    data = struct.pack('>HH', 0x0504, len(header)) + header + cc_principal(as_rep.cname)
    data += credential(as_rep.cname, as_rep, as_part) + credential(tgs_rep.cname, tgs_rep, tgs_part)
    (out / 'krb5cc_jane').write_bytes(data)


def krb5_conf():
    (out / 'krb5.conf').write_text(f'''[libdefaults]
    default_realm = {REALM}
    dns_lookup_kdc = false
    allow_weak_crypto = true
    permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96 rc4-hmac

[realms]
    {REALM} = {{
        kdc = 192.0.2.88
        admin_server = 192.0.2.88
    }}

[domain_realm]
    .test-files.example = {REALM}
    test-files.example = {REALM}
''')


def main():
    keytab()
    ccache()
    krb5_conf()


if __name__ == '__main__':
    main()
