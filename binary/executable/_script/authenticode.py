#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["cryptography", "asn1crypto"]
# ///
# Authenticode-signed PE (x86_64 hello world), signed by a code-signing certificate issued by crypto/certificate/chain
# intermediate CA, and a copy changed after signing (hash mismatch).
import hashlib
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from asn1crypto import algos, cms, core, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

executable = Path(__file__).resolve().parent.parent
chain = executable.parent.parent / 'crypto' / 'certificate' / 'chain'
source = executable / 'c_hello_world_windows_pe_x86_64.exe'

SPC_INDIRECT_DATA = '1.3.6.1.4.1.311.2.1.4'
SPC_PE_IMAGE_DATA = '1.3.6.1.4.1.311.2.1.15'
SPC_STATEMENT_TYPE = '1.3.6.1.4.1.311.2.1.11'
SPC_INDIVIDUAL_CODE_SIGNING = '1.3.6.1.4.1.311.2.1.21'
SPC_SP_OPUS_INFO = '1.3.6.1.4.1.311.2.1.12'


class SpcString(core.Choice):
    _alternatives = [('unicode', core.BMPString, {'implicit': 0}), ('ascii', core.IA5String, {'implicit': 1})]


class SpcLink(core.Choice):
    _alternatives = [('url', core.IA5String, {'implicit': 0}), ('moniker', core.Any, {'implicit': 1}),
                     ('file', SpcString, {'explicit': 2})]


class SpcPeImageData(core.Sequence):
    _fields = [('flags', core.BitString), ('file', SpcLink, {'explicit': 0})]


class SpcAttributeTypeAndOptionalValue(core.Sequence):
    _fields = [('type', core.ObjectIdentifier), ('value', SpcPeImageData)]


class DigestInfo(core.Sequence):
    _fields = [('digest_algorithm', algos.DigestAlgorithm), ('digest', core.OctetString)]


class SpcIndirectDataContent(core.Sequence):
    _fields = [('data', SpcAttributeTypeAndOptionalValue), ('message_digest', DigestInfo)]


class SpcSpOpusInfo(core.Sequence):
    _fields = [('program_name', SpcString, {'explicit': 0, 'optional': True}), ('more_info', SpcLink, {'explicit': 1, 'optional': True})]


class SpcContentInfo(core.Sequence):
    # PKCS#7 v1.5: the content is the DER value itself, not wrapped in an OCTET STRING as in CMS
    _fields = [('content_type', cms.ContentType), ('content', SpcIndirectDataContent, {'explicit': 0})]


class AuthenticodeSignedData(core.Sequence):
    _fields = [('version', cms.CMSVersion), ('digest_algorithms', cms.DigestAlgorithms), ('content_info', SpcContentInfo),
               ('certificates', cms.CertificateSet, {'implicit': 0, 'optional': True}), ('signer_infos', cms.SignerInfos)]


class AuthenticodeContentInfo(core.Sequence):
    _fields = [('content_type', cms.ContentType), ('content', AuthenticodeSignedData, {'explicit': 0})]


def pe_offsets(data):
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    optional = pe + 24
    magic = struct.unpack_from('<H', data, optional)[0]
    directories = optional + (112 if magic == 0x20B else 96)
    return optional + 64, directories + 4 * 8  # CheckSum, security directory (index 4)


def authenticode_digest(data):
    checksum, security = pe_offsets(data)
    cert_offset = struct.unpack_from('<I', data, security)[0] or len(data)
    return hashlib.sha256(data[:checksum] + data[checksum + 4:security] + data[security + 8:cert_offset]).digest()


def pe_checksum(data):
    checksum_offset, _ = pe_offsets(data)
    total = 0
    padded = data + b'\0' * (len(data) % 2)
    for i in range(0, len(padded), 2):
        if i == checksum_offset or i == checksum_offset + 2:
            continue
        total += struct.unpack_from('<H', padded, i)[0]
        total = (total & 0xFFFF) + (total >> 16)
    return ((total & 0xFFFF) + (total >> 16) + len(data)) & 0xFFFFFFFF


# Code-signing certificate from the intermediate CA
intermediate_key = serialization.load_pem_private_key((chain / 'intermediate_ca_key.pem').read_bytes(), None)
intermediate_pem = (chain / 'intermediate_ca_cert.pem').read_bytes()
intermediate = x509.load_pem_x509_certificate(intermediate_pem)
key = rsa.generate_private_key(65537, 2048)
now = datetime.now(timezone.utc).replace(microsecond=0)
certificate = (x509.CertificateBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test Files Code Signing'),
                                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Test Files')]))
               .issuer_name(intermediate.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                            key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(intermediate.public_key()), critical=False)
               .sign(intermediate_key, hashes.SHA256()))
cert_der = certificate.public_bytes(serialization.Encoding.DER)
(executable / 'authenticode_signer_cert.pem').write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

# PE padded to 8 bytes (the padding is hashed), then signed
data = bytearray(source.read_bytes())
data += b'\0' * (-len(data) % 8)
indirect = SpcIndirectDataContent({
    'data': {'type': SPC_PE_IMAGE_DATA, 'value': {'flags': core.BitString(()), 'file': SpcLink(
        name='file', value=SpcString(name='unicode', value='<<<Obsolete>>>'))}},
    'message_digest': {'digest_algorithm': {'algorithm': 'sha256'}, 'digest': authenticode_digest(bytes(data))},
})
content_value = indirect.dump()[len(indirect.dump()) - len(indirect.contents):]  # digest covers the content without tag and length
signed_attributes = cms.CMSAttributes([
    cms.CMSAttribute({'type': 'content_type', 'values': [SPC_INDIRECT_DATA]}),
    cms.CMSAttribute({'type': SPC_STATEMENT_TYPE, 'values': [core.SequenceOf(spec=core.ObjectIdentifier, value=[SPC_INDIVIDUAL_CODE_SIGNING])]}),
    cms.CMSAttribute({'type': SPC_SP_OPUS_INFO, 'values': [SpcSpOpusInfo({'program_name': SpcString(name='unicode', value='test_files hello world')})]}),
    cms.CMSAttribute({'type': 'message_digest', 'values': [hashlib.sha256(content_value).digest()]}),
])
signature = key.sign(signed_attributes.dump(), padding.PKCS1v15(), hashes.SHA256())
asn1_cert = asn1_x509.Certificate.load(cert_der)
signed_data = AuthenticodeSignedData({
    'version': 'v1',
    'digest_algorithms': [{'algorithm': 'sha256'}],
    'content_info': {'content_type': SPC_INDIRECT_DATA, 'content': indirect},
    'certificates': [asn1_cert, asn1_x509.Certificate.load(intermediate.public_bytes(serialization.Encoding.DER))],
    'signer_infos': [{
        'version': 'v1',
        'sid': {'issuer_and_serial_number': {'issuer': asn1_cert.issuer, 'serial_number': asn1_cert.serial_number}},
        'digest_algorithm': {'algorithm': 'sha256'},
        'signed_attrs': signed_attributes,
        'signature_algorithm': {'algorithm': 'rsassa_pkcs1v15'},
        'signature': signature,
    }],
})
pkcs7 = AuthenticodeContentInfo({'content_type': 'signed_data', 'content': signed_data}).dump()
pkcs7 += b'\0' * (-len(pkcs7) % 8)
win_certificate = struct.pack('<IHH', 8 + len(pkcs7), 0x0200, 0x0002) + pkcs7

checksum_offset, security_offset = pe_offsets(bytes(data))
struct.pack_into('<II', data, security_offset, len(data), len(win_certificate))
data += win_certificate
struct.pack_into('<I', data, checksum_offset, pe_checksum(bytes(data)))
(executable / 'c_hello_world_windows_pe_x86_64_authenticode_signed.exe').write_bytes(bytes(data))

# Changed after signing: one byte of the "Hello" string
tampered = bytearray(data)
position = tampered.find(b'Hello')
if position < 0:
    raise ValueError('no "Hello" string in the PE to change')
tampered[position] = ord('J')
(executable / 'c_hello_world_windows_pe_x86_64_authenticode_tampered.exe').write_bytes(bytes(tampered))
