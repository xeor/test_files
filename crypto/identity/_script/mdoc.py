#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cbor2<6", "cryptography>=44", "pycose"]  # pycose needs cbor2 lists, 6.x decodes tuples
# ///
# mdoc/: ISO/IEC 18013-5 mDL DeviceResponse for the device engagement in image/barcode/qr/auth/mdl_device_engagement.png:
# SessionTranscript = [DeviceEngagementBytes from the QR, EReaderKeyBytes, null (QR handover)]. IACA root and document
# signer certificates, MSO signed by the DS (x5chain), device signature by the MSO device key. Tampered element,
# expired MSO and a device signature over another session. Signatures checked with pycose, digests and chain here.
import base64
import datetime
import hashlib
import json
import sys
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from pycose.keys import CoseKey
from pycose.messages import Sign1Message

crypto = Path(__file__).resolve().parent.parent.parent
out = crypto / 'identity' / 'mdoc'
sys.path.insert(0, str(crypto.parent / 'image' / 'barcode' / '_script'))
from auth_pairing import mdoc_engagement  # noqa: E402

DOC_TYPE, NAMESPACE = 'org.iso.18013.5.1.mDL', 'org.iso.18013.5.1'
ALG, X5CHAIN, ES256 = 1, 33, -7
MDL_DS_EKU = x509.ObjectIdentifier('1.0.18013.5.1.2')
SIGNED = datetime.datetime(2013, 6, 24, tzinfo=datetime.UTC)
ELEMENTS = {'family_name': 'Doe', 'given_name': 'Jane', 'birth_date': cbor2.CBORTag(1004, '1990-01-01'),
            'issue_date': cbor2.CBORTag(1004, '2013-06-24'), 'expiry_date': cbor2.CBORTag(1004, '2033-06-24'),
            'issuing_country': 'NO', 'issuing_authority': 'Test Files DMV', 'document_number': 'TF1372032',
            'age_over_18': True, 'driving_privileges': [{'vehicle_category_code': 'B', 'issue_date': cbor2.CBORTag(1004, '2013-06-24')}]}


def derived(label):
    return ec.derive_private_key(int.from_bytes(hashlib.sha256(label.encode()).digest()) % (2 ** 255), ec.SECP256R1())


iaca_key, ds_key = derived('test_files mdl IACA'), derived('test_files mdl DS')
device_key, reader_key = derived('test_files mdl DeviceKey'), derived('test_files mdl EReaderKey')


def cose_key(public_key):
    n = public_key.public_numbers()
    return {1: 2, -1: 1, -2: n.x.to_bytes(32, 'big'), -3: n.y.to_bytes(32, 'big')}


def tag24(value):
    return cbor2.CBORTag(24, cbor2.dumps(value))


def tdate(value):
    return cbor2.CBORTag(0, value.strftime('%Y-%m-%dT%H:%M:%SZ'))


def sign1(key, payload, unprotected, detached=False):
    protected = cbor2.dumps({ALG: ES256})
    to_sign = cbor2.dumps(['Signature1', protected, b'', payload])
    r, s = decode_dss_signature(key.sign(to_sign, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return [protected, unprotected, None if detached else payload, r.to_bytes(32, 'big') + s.to_bytes(32, 'big')]


def certificates():
    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, 'NO'), x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, 'Test'),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Test Files DMV'), x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    alt = x509.IssuerAlternativeName([x509.UniformResourceIdentifier('https://test-files.example/mdl')])
    iaca = (x509.CertificateBuilder().subject_name(name('Test Files IACA')).issuer_name(name('Test Files IACA'))
            .public_key(iaca_key.public_key()).serial_number(0x1ACA).not_valid_before(SIGNED)
            .not_valid_after(SIGNED + datetime.timedelta(days=365 * 100))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(iaca_key.public_key()), critical=False)
            .add_extension(alt, critical=False)
            .sign(iaca_key, hashes.SHA256(), ecdsa_deterministic=True))
    ds = (x509.CertificateBuilder().subject_name(name('Test Files Document Signer')).issuer_name(iaca.subject)
          .public_key(ds_key.public_key()).serial_number(0xD5).not_valid_before(SIGNED)
          .not_valid_after(SIGNED + datetime.timedelta(days=365 * 100))
          .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
          .add_extension(x509.ExtendedKeyUsage([MDL_DS_EKU]), critical=True)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(iaca_key.public_key()), critical=False)
          .add_extension(alt, critical=False)
          .sign(iaca_key, hashes.SHA256(), ecdsa_deterministic=True))
    return iaca, ds


def session_transcript(engagement, reader):
    return [cbor2.CBORTag(24, engagement), tag24(cose_key(reader.public_key())), None]


def document(ds, transcript, valid_until, tamper=False):
    items = [tag24({'digestID': i, 'random': hashlib.sha256(f'test_files mdl salt {name}'.encode()).digest()[:16],
                    'elementIdentifier': name, 'elementValue': value}) for i, (name, value) in enumerate(ELEMENTS.items())]
    digests = {i: hashlib.sha256(cbor2.dumps(item)).digest() for i, item in enumerate(items)}
    mso = {'version': '1.0', 'digestAlgorithm': 'SHA-256', 'valueDigests': {NAMESPACE: digests},
           'deviceKeyInfo': {'deviceKey': cose_key(device_key.public_key())}, 'docType': DOC_TYPE,
           'validityInfo': {'signed': tdate(SIGNED), 'validFrom': tdate(SIGNED), 'validUntil': tdate(valid_until)}}
    issuer_auth = sign1(ds_key, cbor2.dumps(tag24(mso)), {X5CHAIN: ds.public_bytes(serialization.Encoding.DER)})
    if tamper:
        item = cbor2.loads(items[1].value)
        items[1] = tag24({**item, 'elementValue': 'Mallory'})
    device_namespaces = tag24({})
    device_auth = cbor2.dumps(tag24(['DeviceAuthentication', transcript, DOC_TYPE, device_namespaces]))
    return {'docType': DOC_TYPE, 'issuerSigned': {'nameSpaces': {NAMESPACE: items}, 'issuerAuth': issuer_auth},
            'deviceSigned': {'nameSpaces': device_namespaces,
                             'deviceAuth': {'deviceSignature': sign1(device_key, device_auth, {}, detached=True)}}}


def device_response(doc):
    return cbor2.dumps({'version': '1.0', 'documents': [doc], 'status': 0})


def verify(data, transcript, iaca, now):
    """Returns the first failed check, or None."""
    doc = cbor2.loads(data)['documents'][0]
    issuer_auth = doc['issuerSigned']['issuerAuth']
    ds = x509.load_der_x509_certificate(issuer_auth[1][X5CHAIN])
    ds.verify_directly_issued_by(iaca)
    message = Sign1Message.decode(cbor2.dumps(cbor2.CBORTag(18, list(issuer_auth))))
    message.key = CoseKey.from_dict(cose_key(ds.public_key()))
    if not message.verify_signature():
        return 'issuer signature'
    mso = cbor2.loads(cbor2.loads(issuer_auth[2]).value)
    validity = mso['validityInfo']
    if not validity['validFrom'] <= now <= validity['validUntil']:
        return 'validity'
    for item in doc['issuerSigned']['nameSpaces'][NAMESPACE]:
        digest_id = cbor2.loads(item.value)['digestID']
        if hashlib.sha256(cbor2.dumps(item)).digest() != mso['valueDigests'][NAMESPACE][digest_id]:
            return 'digest'
    device_signature = doc['deviceSigned']['deviceAuth']['deviceSignature']
    payload = cbor2.dumps(tag24(['DeviceAuthentication', transcript, DOC_TYPE, doc['deviceSigned']['nameSpaces']]))
    message = Sign1Message.decode(cbor2.dumps(cbor2.CBORTag(18, [*device_signature[:2], payload, device_signature[3]])))
    message.key = CoseKey.from_dict(mso['deviceKeyInfo']['deviceKey'])
    return None if message.verify_signature() else 'device signature'


def main():
    out.mkdir(exist_ok=True)
    engagement = base64.urlsafe_b64decode(mdoc_engagement().removeprefix('mdoc:') + '==')
    transcript = session_transcript(engagement, reader_key)
    other = session_transcript(engagement, derived('test_files mdl other EReaderKey'))
    iaca, ds = certificates()
    until = SIGNED + datetime.timedelta(days=365 * 20)
    files = {'device_response.cbor': (document(ds, transcript, until), None, 'valid'),
             'device_response_tampered_element.cbor': (document(ds, transcript, until, tamper=True), 'digest', 'broken'),
             'device_response_expired_mso.cbor': (document(ds, transcript, SIGNED + datetime.timedelta(days=30)), 'validity', 'broken'),
             'device_response_other_session.cbor': (document(ds, other, until), 'device signature', 'hostile')}
    now = datetime.datetime(2014, 1, 1, tzinfo=datetime.UTC)
    for name, (doc, failure, _) in files.items():
        data = device_response(doc)
        assert verify(data, transcript, iaca, now) == failure, name
        (out / name).write_bytes(data)
    (out / 'session_transcript.cbor').write_bytes(cbor2.dumps(transcript))
    (out / 'iaca_cert.pem').write_bytes(iaca.public_bytes(serialization.Encoding.PEM))
    (out / 'document_signer_cert.pem').write_bytes(ds.public_bytes(serialization.Encoding.PEM))
    expected = {'doc_type': DOC_TYPE, 'engagement_qr': 'image/barcode/qr/auth/mdl_device_engagement.png',
                'session_transcript': 'session_transcript.cbor', 'trust_anchor': 'iaca_cert.pem', 'verify_at': '2014-01-01T00:00:00Z',
                'elements': ELEMENTS,
                'files': {name: {'expect': expect, 'fails': failure} for name, (_, failure, expect) in files.items()}}
    (out / 'expected.json').write_text(json.dumps(expected, indent=2, default=lambda tag: tag.value) + '\n')


if __name__ == '__main__':
    main()
