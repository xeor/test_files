#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography", "asn1crypto"]
# ///
"""PKI artefacts around chain/ (issuer: the intermediate CA), in pki/.

CRL (empty, leaf revoked, expired), OCSP request and responses (good, revoked, expired), RFC 3161 timestamp,
CMS SignedData (detached, attached, BER indefinite length) and EnvelopedData, Certificate Transparency
(precertificate, certificate with embedded SCT, SCT list; fake log key), cross-signed intermediate,
attribute certificate. Needs openssl >= 3 on PATH.
"""
import hashlib
import struct
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from asn1crypto import cms as asn1_cms
from asn1crypto import core, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

base = Path(__file__).resolve().parent.parent
chain = base / 'chain'
out = base / 'pki'
out.mkdir(exist_ok=True)
repo = base.parent.parent
lorem = repo / 'crypto' / 'encrypted' / '_sourcefiles' / 'lorem.txt'
PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2126, 1, 1, tzinfo=timezone.utc)
ISSUED = datetime(2026, 12, 1, tzinfo=timezone.utc)
EXPIRED = datetime(2026, 2, 1, tzinfo=timezone.utc)
SCT_TIME = datetime(2026, 12, 17, tzinfo=timezone.utc)


def load_cert(name):
    return x509.load_pem_x509_certificate((chain / name).read_bytes())


def load_key(name):
    return serialization.load_pem_private_key((chain / name).read_bytes(), None)


root, root_key = load_cert('root_ca_cert.pem'), load_key('root_ca_key.pem')
intermediate, intermediate_key = load_cert('intermediate_ca_cert.pem'), load_key('intermediate_ca_key.pem')
leaf, leaf_key = load_cert('leaf_cert.pem'), load_key('leaf_key.pem')


def write_key(path, key):
    path.write_bytes(key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def openssl(*args, cwd=out):
    result = subprocess.run(['openssl', *map(str, args)], cwd=cwd, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f'openssl {args[0]} failed ({result.returncode}): {result.stderr}')


def end_entity(cn, key, serial, extra=(), eku=ExtendedKeyUsageOID.SERVER_AUTH, san=True):
    builder = (x509.CertificateBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
               .issuer_name(intermediate.subject).public_key(key.public_key()).serial_number(serial)
               .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.ExtendedKeyUsage([eku]), critical=eku == ExtendedKeyUsageOID.TIME_STAMPING)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(intermediate_key.public_key()),
                              critical=False))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    for extension, critical in extra:
        builder = builder.add_extension(extension, critical=critical)
    return builder


def revocation():
    revoked_key = ec.generate_private_key(ec.SECP256R1())
    revoked = end_entity('revoked.test-files.example', revoked_key, 0x7E57_0001).sign(intermediate_key, hashes.SHA256())
    (out / 'revoked_leaf_cert.pem').write_bytes(revoked.public_bytes(PEM))
    write_key(out / 'revoked_leaf_key.pem', revoked_key)

    def crl(entries, this_update, next_update, number):
        builder = (x509.CertificateRevocationListBuilder().issuer_name(intermediate.subject)
                   .last_update(this_update).next_update(next_update)
                   .add_extension(x509.CRLNumber(number), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(intermediate_key.public_key()),
                                  critical=False))
        for serial, reason in entries:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(ISSUED)
                .add_extension(x509.CRLReason(reason), critical=False).build())
        return builder.sign(intermediate_key, hashes.SHA256())

    empty = crl([], ISSUED, NOT_AFTER, 1)
    revoked_crl = crl([(revoked.serial_number, x509.ReasonFlags.key_compromise)], ISSUED, NOT_AFTER, 2)
    expired = crl([(revoked.serial_number, x509.ReasonFlags.key_compromise)], NOT_BEFORE, EXPIRED, 3)
    (out / 'crl_empty.pem').write_bytes(empty.public_bytes(PEM))
    (out / 'crl_revoked_leaf.pem').write_bytes(revoked_crl.public_bytes(PEM))
    (out / 'crl_revoked_leaf.crl').write_bytes(revoked_crl.public_bytes(DER))
    (out / 'crl_expired.pem').write_bytes(expired.public_bytes(PEM))

    def response(cert, status, next_update, revocation_time=None):
        return (ocsp.OCSPResponseBuilder()
                .add_response(cert=cert, issuer=intermediate, algorithm=hashes.SHA1(), cert_status=status,
                              this_update=ISSUED if next_update == NOT_AFTER else NOT_BEFORE, next_update=next_update,
                              revocation_time=revocation_time,
                              revocation_reason=x509.ReasonFlags.key_compromise if revocation_time else None)
                .responder_id(ocsp.OCSPResponderEncoding.HASH, intermediate)
                .sign(intermediate_key, hashes.SHA256()))

    request = ocsp.OCSPRequestBuilder().add_certificate(leaf, intermediate, hashes.SHA1()).build()
    (out / 'ocsp_request_leaf.der').write_bytes(request.public_bytes(DER))
    (out / 'ocsp_response_good.der').write_bytes(
        response(leaf, ocsp.OCSPCertStatus.GOOD, NOT_AFTER).public_bytes(DER))
    (out / 'ocsp_response_revoked.der').write_bytes(
        response(revoked, ocsp.OCSPCertStatus.REVOKED, NOT_AFTER, ISSUED).public_bytes(DER))
    (out / 'ocsp_response_expired.der').write_bytes(
        response(leaf, ocsp.OCSPCertStatus.GOOD, EXPIRED).public_bytes(DER))
    (out / 'ocsp_response_unauthorized.der').write_bytes(
        ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.UNAUTHORIZED).public_bytes(DER))


def timestamp_and_cms(tmp):
    tsa_key = ec.generate_private_key(ec.SECP256R1())
    tsa = end_entity('Test Files TSA', tsa_key, 0x7E57_0002, eku=ExtendedKeyUsageOID.TIME_STAMPING,
                     san=False).sign(intermediate_key, hashes.SHA256())
    (out / 'tsa_cert.pem').write_bytes(tsa.public_bytes(PEM))
    write_key(tmp / 'tsa_key.pem', tsa_key)
    (tmp / 'serial').write_text('01\n')
    (tmp / 'ts.cnf').write_text(f'''[tsa]
default_tsa = tsa1
[tsa1]
serial = {tmp}/serial
signer_digest = sha256
default_policy = 1.3.6.1.4.1.99999.1
digests = sha256, sha384, sha512
accuracy = secs:1
ess_cert_id_alg = sha256
ess_cert_id_chain = no
''')
    openssl('ts', '-query', '-data', lorem, '-sha256', '-cert', '-no_nonce', '-out', 'timestamp_request_lorem.tsq')
    openssl('ts', '-reply', '-config', tmp / 'ts.cnf', '-queryfile', 'timestamp_request_lorem.tsq', '-signer', 'tsa_cert.pem',
            '-inkey', tmp / 'tsa_key.pem', '-out', 'timestamp_response_lorem.tsr')
    openssl('ts', '-reply', '-config', tmp / 'ts.cnf', '-queryfile', 'timestamp_request_lorem.tsq', '-signer', 'tsa_cert.pem',
            '-inkey', tmp / 'tsa_key.pem', '-token_out', '-out', 'timestamp_token_lorem.tst')
    (tmp / 'ca.pem').write_bytes(root.public_bytes(PEM))
    (tmp / 'untrusted.pem').write_bytes(intermediate.public_bytes(PEM) + tsa.public_bytes(PEM))
    openssl('ts', '-verify', '-in', 'timestamp_response_lorem.tsr', '-data', lorem, '-CAfile', tmp / 'ca.pem',
            '-untrusted', tmp / 'untrusted.pem')

    signer = ['-signer', chain / 'leaf_cert.pem', '-inkey', chain / 'leaf_key.pem', '-certfile',
              chain / 'intermediate_ca_cert.pem', '-md', 'sha256']
    openssl('cms', '-sign', '-in', lorem, '-binary', *signer, '-outform', 'DER', '-out', 'cms_signed_detached_lorem.p7s')
    openssl('cms', '-sign', '-in', lorem, '-binary', '-nodetach', *signer, '-outform', 'DER',
            '-out', 'cms_signed_attached_lorem.p7m')
    openssl('cms', '-sign', '-in', lorem, '-binary', '-nodetach', '-stream', *signer, '-outform', 'DER',
            '-out', 'cms_signed_ber_indefinite_length_lorem.p7m')
    openssl('cms', '-encrypt', '-in', lorem, '-binary', '-aes-256-gcm', '-recip', chain / 'leaf_cert.pem', '-outform', 'DER',
            '-out', 'cms_enveloped_to_leaf_lorem.p7m')
    for name in ('cms_signed_attached_lorem.p7m', 'cms_signed_ber_indefinite_length_lorem.p7m'):
        openssl('cms', '-verify', '-in', name, '-inform', 'DER', '-binary', '-CAfile', tmp / 'ca.pem', '-purpose', 'any',
                '-out', tmp / 'verified.txt')
        assert (tmp / 'verified.txt').read_bytes() == lorem.read_bytes()
    openssl('cms', '-verify', '-in', 'cms_signed_detached_lorem.p7s', '-inform', 'DER', '-binary', '-content', lorem,
            '-CAfile', tmp / 'ca.pem', '-purpose', 'any', '-out', tmp / 'verified.txt')
    openssl('cms', '-decrypt', '-in', 'cms_enveloped_to_leaf_lorem.p7m', '-inform', 'DER', '-inkey', chain / 'leaf_key.pem',
            '-out', tmp / 'decrypted.txt')
    assert (tmp / 'decrypted.txt').read_bytes() == lorem.read_bytes()
    assert (out / 'cms_signed_ber_indefinite_length_lorem.p7m').read_bytes()[1] == 0x80  # indefinite length


def certificate_transparency():
    # RFC 6962 v1 SCT from a fake log over the precertificate entry, embedded in the final certificate.
    log_key = ec.generate_private_key(ec.SECP256R1())
    log_public = log_key.public_key().public_bytes(DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    (out / 'ct_log_public_key.pem').write_bytes(
        log_key.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    key = ec.generate_private_key(ec.SECP256R1())
    write_key(out / 'ct_leaf_key.pem', key)
    poison = x509.UnrecognizedExtension(ObjectIdentifier('1.3.6.1.4.1.11129.2.4.3'), b'\x05\x00')
    serial = 0x7E57_0003
    precert = end_entity('ct.test-files.example', key, serial, [(poison, True)]).sign(intermediate_key, hashes.SHA256())
    (out / 'ct_precertificate.pem').write_bytes(precert.public_bytes(PEM))

    tbs = end_entity('ct.test-files.example', key, serial).sign(intermediate_key, hashes.SHA256()).tbs_certificate_bytes
    issuer_key_hash = hashlib.sha256(
        intermediate.public_key().public_bytes(DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()
    timestamp = int(SCT_TIME.timestamp() * 1000)
    signed = (struct.pack('>BBQH', 0, 0, timestamp, 1) + issuer_key_hash + len(tbs).to_bytes(3, 'big') + tbs +
              struct.pack('>H', 0))
    signature = log_key.sign(signed, ec.ECDSA(hashes.SHA256()))
    sct = (struct.pack('>B', 0) + hashlib.sha256(log_public).digest() + struct.pack('>QH', timestamp, 0) +
           struct.pack('>BBH', 4, 3, len(signature)) + signature)
    sct_list = struct.pack('>HH', len(sct) + 2, len(sct)) + sct
    (out / 'ct_sct_list.bin').write_bytes(sct_list)
    extension = x509.UnrecognizedExtension(ObjectIdentifier('1.3.6.1.4.1.11129.2.4.2'),
                                           core.OctetString(sct_list).dump())
    final = end_entity('ct.test-files.example', key, serial, [(extension, False)]).sign(intermediate_key, hashes.SHA256())
    (out / 'ct_certificate_with_embedded_sct.pem').write_bytes(final.public_bytes(PEM))
    parsed = x509.load_pem_x509_certificate(final.public_bytes(PEM)).extensions.get_extension_for_class(
        x509.PrecertificateSignedCertificateTimestamps).value
    assert parsed[0].log_id == hashlib.sha256(log_public).digest()
    log_key.public_key().verify(signature, signed, ec.ECDSA(hashes.SHA256()))


def cross_signed():
    # Second root signs the existing intermediate (same subject and key): two valid paths for the leaf.
    root2_key = ec.generate_private_key(ec.SECP384R1())
    root2_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test Files Root CA 2')])
    root2 = (x509.CertificateBuilder().subject_name(root2_name).issuer_name(root2_name)
             .public_key(root2_key.public_key()).serial_number(0x7E57_0004)
             .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(root2_key.public_key()), critical=False)
             .sign(root2_key, hashes.SHA384()))
    cross = (x509.CertificateBuilder().subject_name(intermediate.subject).issuer_name(root2_name)
             .public_key(intermediate.public_key()).serial_number(0x7E57_0005)
             .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(intermediate.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root2_key.public_key()), critical=False)
             .sign(root2_key, hashes.SHA384()))
    (out / 'cross_root2_ca_cert.pem').write_bytes(root2.public_bytes(PEM))
    (out / 'cross_signed_intermediate_by_root2.pem').write_bytes(cross.public_bytes(PEM))
    (out / 'cross_signed_fullchain_via_root2.pem').write_bytes(
        leaf.public_bytes(PEM) + cross.public_bytes(PEM) + root2.public_bytes(PEM))


def attribute_certificate():
    # RFC 5755 AttributeCertificate: role for the leaf's holder, issued by the intermediate.
    def names(cert):
        return asn1_x509.GeneralNames([asn1_x509.GeneralName(
            name='directory_name', value=asn1_x509.Name.load(cert.subject.public_bytes()))])
    algorithm = asn1_cms.SignedDigestAlgorithm({'algorithm': 'sha256_ecdsa'})
    info = asn1_cms.AttributeCertificateInfoV2({
        'version': 'v2',
        'holder': {'base_certificate_id': {'issuer': names(intermediate), 'serial': leaf.serial_number}},
        'issuer': asn1_cms.AttCertIssuer(name='v2_form', value={'issuer_name': names(intermediate)}),
        'signature': algorithm,
        'serial_number': 0x7E57_0006,
        'att_cert_validity_period': {'not_before_time': core.GeneralizedTime(NOT_BEFORE),
                                     'not_after_time': core.GeneralizedTime(NOT_AFTER)},
        'attributes': [{'type': 'role', 'values': [asn1_cms.RoleSyntax({'role_name': asn1_x509.GeneralName(
            name='uniform_resource_identifier', value='urn:test-files.example:role:admin')})]}],
    })
    signature = intermediate_key.sign(info.dump(), ec.ECDSA(hashes.SHA256()))
    cert = asn1_cms.AttributeCertificateV2({'ac_info': info, 'signature_algorithm': algorithm, 'signature': signature})
    (out / 'attribute_certificate_role_admin.der').write_bytes(cert.dump())


def main():
    revocation()
    with tempfile.TemporaryDirectory() as tmp:
        timestamp_and_cms(Path(tmp))
    certificate_transparency()
    cross_signed()
    attribute_certificate()


if __name__ == '__main__':
    main()
