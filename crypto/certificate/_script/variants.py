#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["cryptography"]
# ///
"""Test CA chain plus certificate variants issued by its intermediate.

chain/     root -> intermediate -> leaf, as PEM, DER, PKCS#7 and PKCS#12 (p4ssw0rd)
variants/  unusual but valid certificates
invalid/   certificates that must fail validation
pqc/       post-quantum certificates (OpenSSL >= 3.5)

All names are under test-files.example. Validity is 2026-01-01 to 2126-01-01 unless the name says otherwise.
"""
import base64
import ipaddress
import subprocess
import warnings
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

base = Path(__file__).resolve().parent.parent
DOMAIN = 'test-files.example'
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2126, 1, 1, tzinfo=timezone.utc)
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


def folder(name):
    path = base / name
    path.mkdir(exist_ok=True)
    return path


def name(cn=None, *attributes):
    parts = [x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn is not None else []
    return x509.Name(parts + list(attributes))


def utf8_string(value):
    data = value.encode()
    return bytes([0x0C, len(data)]) + data


def write_key(path, key):
    path.write_bytes(key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def write_pem(path, *certs):
    path.write_bytes(b''.join(cert.public_bytes(PEM) for cert in certs))


def sign_algorithm(key, digest):
    return None if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)) else digest


def ca(subject, key, issuer=None, issuer_key=None, path_length=None, key_cert_sign=True, constraints=None):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, key_cert_sign, True, False, False), critical=True
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if issuer_key:
        builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    if constraints:
        builder = builder.add_extension(constraints, critical=True)
    signer = issuer_key or key
    return builder.sign(signer, sign_algorithm(signer, hashes.SHA256()))


def leaf(
    issuer,
    issuer_key,
    key,
    subject=None,
    san=None,
    san_critical=False,
    not_before=NOT_BEFORE,
    not_after=NOT_AFTER,
    eku=(ExtendedKeyUsageOID.SERVER_AUTH,),
    digest=hashes.SHA256(),
    extra=(),
    serial=None,
):
    subject = name(DOMAIN) if subject is None else subject
    san = [x509.DNSName(DOMAIN)] if san is None else san
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=san_critical)
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    for extension, critical in extra:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(issuer_key, sign_algorithm(issuer_key, digest))


# chain/
chain = folder('chain')
root_key = ec.generate_private_key(ec.SECP384R1())
root = ca(name('Test Files Root CA'), root_key, path_length=1)
intermediate_key = ec.generate_private_key(ec.SECP256R1())
intermediate = ca(name('Test Files Intermediate CA'), intermediate_key, root, root_key, path_length=0)
leaf_key = ec.generate_private_key(ec.SECP256R1())
leaf_cert = leaf(intermediate, intermediate_key, leaf_key)

for label, cert, key in (('root_ca', root, root_key), ('intermediate_ca', intermediate, intermediate_key), ('leaf', leaf_cert, leaf_key)):
    write_pem(chain / f'{label}_cert.pem', cert)
    write_key(chain / f'{label}_key.pem', key)
write_pem(chain / 'fullchain.pem', leaf_cert, intermediate)
(chain / 'leaf_cert.der').write_bytes(leaf_cert.public_bytes(DER))
(chain / 'chain.p7b').write_bytes(pkcs7.serialize_certificates([leaf_cert, intermediate, root], DER))
(chain / 'leaf_p4ssw0rd.p12').write_bytes(
    pkcs12.serialize_key_and_certificates(
        b'leaf', leaf_key, leaf_cert, [intermediate, root], serialization.BestAvailableEncryption(b'p4ssw0rd')
    )
)


def issue(path, **kwargs):
    write_pem(path, leaf(intermediate, intermediate_key, kwargs.pop('key', leaf_key), **kwargs))


# variants/
variants = folder('variants')
issue(variants / 'san_1000_dns.pem', san=[x509.DNSName(f'host{i:04}.{DOMAIN}') for i in range(1000)])
label_63 = 'a' * 63
long_dns = '.'.join([label_63, label_63, label_63, 'b' * (253 - 3 * 64 - len(DOMAIN) - 1), DOMAIN])
assert len(long_dns) == 253
issue(variants / 'san_dns_253_chars_labels_63_chars.pem', san=[x509.DNSName(long_dns)])
cn_64 = ('c' * (64 - len(DOMAIN) - 1)) + '.' + DOMAIN
issue(variants / 'cn_64_chars.pem', subject=name(cn_64), san=[x509.DNSName(cn_64)])
issue(variants / 'san_wildcard.pem', subject=name(f'*.{DOMAIN}'), san=[x509.DNSName(f'*.{DOMAIN}'), x509.DNSName(DOMAIN)])
issue(
    variants / 'san_ip_v4_v6.pem',
    san=[x509.IPAddress(ipaddress.ip_address(ip)) for ip in ('127.0.0.1', '192.0.2.10', '::1', '2001:db8::10')],
)
issue(
    variants / 'san_all_types.pem',
    san=[
        x509.DNSName(DOMAIN),
        x509.IPAddress(ipaddress.ip_address('192.0.2.10')),
        x509.RFC822Name(f'user@{DOMAIN}'),
        x509.UniformResourceIdentifier(f'https://{DOMAIN}/path?query=1'),
        x509.UniformResourceIdentifier(f'spiffe://{DOMAIN}/ns/default/sa/app'),
        x509.DirectoryName(name('Directory Name', x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Test Files'))),
        x509.RegisteredID(ObjectIdentifier('1.3.6.1.4.1.55555.1')),
        x509.OtherName(ObjectIdentifier('1.3.6.1.4.1.311.20.2.3'), utf8_string(f'user@{DOMAIN}')),  # UPN
    ],
)
idn = 'xn--blbrsyltety-y8ao3x.example'  # blåbærsyltetøy.example
issue(variants / 'san_idn_punycode.pem', subject=name(idn), san=[x509.DNSName(idn)])
issue(
    variants / 'subject_unicode_utf8.pem',
    subject=name(
        '日本語 Blåbærsyltetøy \U0001F600',
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Grüße & Co. «Test»'),
        x509.NameAttribute(NameOID.LOCALITY_NAME, 'مرحبا'),
    ),
)
issue(
    variants / 'subject_many_attributes.pem',
    subject=name(
        DOMAIN,
        x509.NameAttribute(NameOID.COUNTRY_NAME, 'NO'),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, 'Oslo'),
        x509.NameAttribute(NameOID.LOCALITY_NAME, 'Oslo'),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Test Files'),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Unit A'),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Unit B'),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Unit C'),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, '1234567890'),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, f'admin@{DOMAIN}'),
        x509.NameAttribute(NameOID.DOMAIN_COMPONENT, 'test-files'),
        x509.NameAttribute(NameOID.DOMAIN_COMPONENT, 'example'),
    ),
)
issue(
    variants / 'subject_special_characters.pem',
    subject=name(DOMAIN, x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Comma, Plus+ Equals= Quote" Back\\slash <>;#')),
)
issue(
    variants / 'subject_multi_valued_rdn.pem',
    subject=x509.Name(
        [
            x509.RelativeDistinguishedName(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, DOMAIN),
                    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Same RDN'),
                ]
            )
        ]
    ),
)
issue(variants / 'empty_subject_san_critical.pem', subject=x509.Name([]), san_critical=True)
issue(variants / 'cn_differs_from_san.pem', subject=name(f'cn.{DOMAIN}'), san=[x509.DNSName(f'san.{DOMAIN}')])
issue(variants / 'serial_20_bytes.pem', serial=int.from_bytes(b'\x7f' + b'\xff' * 19, 'big'))
issue(variants / 'valid_until_9999.pem', not_after=datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc))
issue(
    variants / 'eku_client_and_server.pem',
    eku=(ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH),
)
issue(variants / 'eku_code_signing.pem', eku=(ExtendedKeyUsageOID.CODE_SIGNING,))
issue(variants / 'eku_email_protection.pem', san=[x509.RFC822Name(f'user@{DOMAIN}')], eku=(ExtendedKeyUsageOID.EMAIL_PROTECTION,))
issue(
    variants / 'many_extensions.pem',
    extra=(
        (
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(x509.oid.AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(f'http://ocsp.{DOMAIN}')),
                    x509.AccessDescription(
                        x509.oid.AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(f'http://ca.{DOMAIN}/intermediate.der')
                    ),
                ]
            ),
            False,
        ),
        (
            x509.CRLDistributionPoints(
                [x509.DistributionPoint([x509.UniformResourceIdentifier(f'http://crl.{DOMAIN}/intermediate.crl')], None, None, None)]
            ),
            False,
        ),
        (x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier('2.23.140.1.2.1'), None)]), False),
        (x509.KeyUsage(True, False, True, False, False, False, False, False, False), True),
        (x509.TLSFeature([x509.TLSFeatureType.status_request]), False),
        (x509.UnrecognizedExtension(ObjectIdentifier('1.3.6.1.4.1.55555.2'), b'\x05\x00'), False),
    ),
)
for label, key in (
    ('rsa_2048', rsa.generate_private_key(65537, 2048)),
    ('rsa_4096', rsa.generate_private_key(65537, 4096)),
    ('ec_p384', ec.generate_private_key(ec.SECP384R1())),
    ('ed25519', ed25519.Ed25519PrivateKey.generate()),
    ('ed448', ed448.Ed448PrivateKey.generate()),
):
    issue(variants / f'key_{label}_cert.pem', key=key)
    write_key(variants / f'key_{label}_key.pem', key)

ed25519_key = ed25519.Ed25519PrivateKey.generate()
write_pem(variants / 'self_signed_ca_ed25519_cert.pem', ca(name('Test Files Ed25519 CA'), ed25519_key))
write_key(variants / 'self_signed_ca_ed25519_key.pem', ed25519_key)

constrained_key = ec.generate_private_key(ec.SECP256R1())
constrained = ca(
    name('Test Files Name Constrained CA'),
    constrained_key,
    root,
    root_key,
    path_length=0,
    constraints=x509.NameConstraints(permitted_subtrees=[x509.DNSName(DOMAIN)], excluded_subtrees=None),
)
write_pem(variants / 'name_constrained_ca_cert.pem', constrained)
write_key(variants / 'name_constrained_ca_key.pem', constrained_key)
write_pem(variants / 'name_constrained_leaf_fullchain.pem', leaf(constrained, constrained_key, leaf_key), constrained)

# invalid/
invalid = folder('invalid')
issue(invalid / 'expired.pem', not_before=datetime(2020, 1, 1, tzinfo=timezone.utc), not_after=datetime(2021, 1, 1, tzinfo=timezone.utc))
issue(invalid / 'not_yet_valid.pem', not_before=datetime(2100, 1, 1, tzinfo=timezone.utc))
issue(invalid / 'hostname_mismatch_other_example.pem', subject=name('other.example'), san=[x509.DNSName('other.example')])
issue(invalid / 'no_san_cn_only.pem', san=[])
issue(invalid / 'empty_subject_san_not_critical.pem', subject=x509.Name([]))
issue(invalid / 'eku_client_auth_only.pem', eku=(ExtendedKeyUsageOID.CLIENT_AUTH,))
weak_key = rsa.generate_private_key(65537, 1024)
issue(invalid / 'rsa_1024_weak_key.pem', key=weak_key)
issue(
    invalid / 'unknown_critical_extension.pem',
    extra=((x509.UnrecognizedExtension(ObjectIdentifier('1.3.6.1.4.1.55555.3'), b'\x05\x00'), True),),
)
cn_over = 'd' * (200 - len(DOMAIN) - 1) + '.' + DOMAIN
with warnings.catch_warnings(action='ignore', category=UserWarning):  # length warning is the point
    issue(
        invalid / 'cn_200_chars_over_limit.pem',
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn_over, _validate=False)]),
    )
issue(
    invalid / 'cn_null_byte.pem',
    subject=name(f'{DOMAIN}\x00.evil.example'),
    san=[x509.DNSName(f'{DOMAIN}\x00.evil.example')],
)

der = bytearray(leaf_cert.public_bytes(DER))
der[-1] ^= 0xFF
(invalid / 'bad_signature.pem').write_bytes(
    b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(bytes(der)) + b'-----END CERTIFICATE-----\n'
)

write_pem(invalid / 'self_signed_leaf.pem', leaf(
    x509.CertificateBuilder().subject_name(name(DOMAIN)).issuer_name(name(DOMAIN)).public_key(leaf_key.public_key())
    .serial_number(1).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER).sign(leaf_key, hashes.SHA256()),
    leaf_key,
    leaf_key,
))
write_pem(invalid / 'issuer_not_ca_fullchain.pem', leaf(leaf_cert, leaf_key, ec.generate_private_key(ec.SECP256R1()), subject=name(f'sub.{DOMAIN}'), san=[x509.DNSName(f'sub.{DOMAIN}')]), leaf_cert, intermediate)

no_sign_key = ec.generate_private_key(ec.SECP256R1())
no_sign = ca(name('Test Files CA without keyCertSign'), no_sign_key, root, root_key, path_length=0, key_cert_sign=False)
write_pem(invalid / 'ca_without_key_cert_sign_fullchain.pem', leaf(no_sign, no_sign_key, leaf_key), no_sign)

sub_ca_key = ec.generate_private_key(ec.SECP256R1())
sub_ca = ca(name('Test Files Sub CA below pathlen 0'), sub_ca_key, intermediate, intermediate_key, path_length=0)
write_pem(invalid / 'path_length_exceeded_fullchain.pem', leaf(sub_ca, sub_ca_key, leaf_key), sub_ca, intermediate)

write_pem(invalid / 'name_constraints_violation_fullchain.pem', leaf(
    constrained, constrained_key, leaf_key, subject=name('other.example'), san=[x509.DNSName('other.example')]
), constrained)

pem = leaf_cert.public_bytes(PEM)
(invalid / 'truncated.pem').write_bytes(pem[: len(pem) // 2])
(invalid / 'garbage_base64.pem').write_bytes(b'-----BEGIN CERTIFICATE-----\nThis is not base64!!\n-----END CERTIFICATE-----\n')
(invalid / 'trailing_data.der').write_bytes(leaf_cert.public_bytes(DER) + b'trailing garbage')
(invalid / 'wrong_pem_label.pem').write_bytes(pem.replace(b'CERTIFICATE', b'PRIVATE KEY'))

# pqc/
pqc = folder('pqc')


def openssl(*args):
    subprocess.run(['openssl', *args], check=True, capture_output=True)


for algorithm in ('ML-DSA-65', 'SLH-DSA-SHA2-128s'):
    label = algorithm.lower().replace('-', '_')
    key = pqc / f'self_signed_{label}_key.pem'
    openssl('genpkey', '-algorithm', algorithm, '-out', key)
    openssl('req', '-x509', '-key', key, '-subj', f'/CN={DOMAIN}', '-addext', f'subjectAltName=DNS:{DOMAIN}',
            '-not_before', '20260101000000Z', '-not_after', '21260101000000Z', '-out', pqc / f'self_signed_{label}_cert.pem')

openssl('genpkey', '-algorithm', 'ML-DSA-87', '-out', pqc / 'ml_dsa_87_ca_key.pem')
openssl('req', '-x509', '-key', pqc / 'ml_dsa_87_ca_key.pem', '-subj', '/CN=Test Files ML-DSA-87 CA',
        '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
        '-not_before', '20260101000000Z', '-not_after', '21260101000000Z', '-out', pqc / 'ml_dsa_87_ca_cert.pem')
openssl('genpkey', '-algorithm', 'ML-DSA-44', '-out', pqc / 'ml_dsa_44_leaf_key.pem')
openssl('req', '-x509', '-key', pqc / 'ml_dsa_44_leaf_key.pem', '-CA', pqc / 'ml_dsa_87_ca_cert.pem',
        '-CAkey', pqc / 'ml_dsa_87_ca_key.pem', '-subj', f'/CN={DOMAIN}', '-addext', f'subjectAltName=DNS:{DOMAIN}',
        '-addext', 'basicConstraints=critical,CA:FALSE', '-not_before', '20260101000000Z', '-not_after', '21260101000000Z',
        '-out', pqc / 'ml_dsa_44_leaf_cert.pem')
# ML-KEM key cannot sign: certificate for the KEM public key, signed by the ML-DSA CA
openssl('genpkey', '-algorithm', 'ML-KEM-768', '-out', pqc / 'ml_kem_768_leaf_key.pem')
openssl('pkey', '-in', pqc / 'ml_kem_768_leaf_key.pem', '-pubout', '-out', pqc / 'ml_kem_768_leaf_public.pem')
extensions = pqc / 'ml_kem_768_leaf.ext'
extensions.write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyEncipherment\nsubjectAltName=DNS:{DOMAIN}\n')
openssl('x509', '-new', '-subj', f'/CN={DOMAIN}', '-force_pubkey', pqc / 'ml_kem_768_leaf_public.pem',
        '-CA', pqc / 'ml_dsa_87_ca_cert.pem', '-CAkey', pqc / 'ml_dsa_87_ca_key.pem', '-extfile', extensions,
        '-not_before', '20260101000000Z', '-not_after', '21260101000000Z', '-out', pqc / 'ml_kem_768_leaf_cert.pem')
extensions.unlink()

# Weak signature hashes: cryptography refuses to sign with them
leaf_public = invalid / 'leaf_public.pem'
leaf_public.write_bytes(leaf_key.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
extensions = invalid / 'weak.ext'
extensions.write_text(
    f'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{DOMAIN}\n'
    'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
)
# ECDSA has no MD5 variant: MD5 is signed by an RSA intermediate (issued by the root), bundled in the file
rsa_ca_key = rsa.generate_private_key(65537, 2048)
rsa_ca = ca(name('Test Files RSA Intermediate CA'), rsa_ca_key, root, root_key, path_length=0)
rsa_ca_cert_file, rsa_ca_key_file = invalid / 'rsa_ca_cert.pem', invalid / 'rsa_ca_key.pem'
write_pem(rsa_ca_cert_file, rsa_ca)
write_key(rsa_ca_key_file, rsa_ca_key)
for digest, ca_cert, ca_key, bundle in (
    ('sha1', chain / 'intermediate_ca_cert.pem', chain / 'intermediate_ca_key.pem', None),
    ('md5', rsa_ca_cert_file, rsa_ca_key_file, rsa_ca),
):
    path = invalid / (f'{digest}_signature_fullchain.pem' if bundle else f'{digest}_signature.pem')
    openssl('x509', '-new', '-subj', f'/CN={DOMAIN}', '-force_pubkey', leaf_public, '-CA', ca_cert, '-CAkey', ca_key,
            '-extfile', extensions, f'-{digest}', '-not_before', '20260101000000Z', '-not_after', '21260101000000Z', '-out', path)
    if bundle:
        path.write_bytes(path.read_bytes() + bundle.public_bytes(PEM))
rsa_ca_cert_file.unlink()
rsa_ca_key_file.unlink()
leaf_public.unlink()
extensions.unlink()
