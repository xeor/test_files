#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography>=44", "fido2>=2"]
# ///
# webauthn/: registration (attestation none, packed self, packed x5c, fido-u2f) and authentication responses as
# WebAuthn L3 JSON for RP test-files.example. Credential key crypto/key/ec_p256; attestation certificate issued by the
# crypto/certificate/chain intermediate. Bad signature, wrong origin and counter rollback variants. Every file is checked
# with python-fido2 (Fido2Server + AttestationVerifier); expected.json has the RP, challenges, key and stored counter.
import base64
import datetime
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fido2.attestation import AttestationVerifier, InvalidSignature, UntrustedAttestation
from fido2.cose import ES256
from fido2.server import Fido2Server, reject_cross_origin
from fido2.utils import websafe_encode
from fido2.webauthn import (AttestationObject, AttestedCredentialData, AuthenticatorData, CollectedClientData,
                            PublicKeyCredentialRpEntity)

crypto = Path(__file__).resolve().parent.parent.parent
out = crypto / 'identity' / 'webauthn'
chain = crypto / 'certificate' / 'chain'
RP_ID, ORIGIN = 'test-files.example', 'https://test-files.example'
REGISTRATION_CHALLENGE = hashlib.sha256(b'test-files webauthn registration').digest()
AUTHENTICATION_CHALLENGE = hashlib.sha256(b'test-files webauthn authentication').digest()
CREDENTIAL_ID = hashlib.sha256(b'test-files webauthn credential').digest()
AAGUID = bytes.fromhex('7e57f11e' + '0' * 24)
STORED_SIGN_COUNT = 4
FIDO_AAGUID_OID = x509.ObjectIdentifier('1.3.6.1.4.1.45724.1.1.4')
UP, UV, AT = AuthenticatorData.FLAG.UP, AuthenticatorData.FLAG.UV, AuthenticatorData.FLAG.AT
NOT_BEFORE, NOT_AFTER = datetime.datetime(2013, 6, 24, tzinfo=datetime.UTC), datetime.datetime(2113, 6, 24, tzinfo=datetime.UTC)


def load_private(path):
    return serialization.load_pem_private_key(path.read_bytes(), None)


credential_key = load_private(crypto / 'key' / 'ec_p256_private.pem')
attestation_key = ec.derive_private_key(int.from_bytes(hashlib.sha256(b'test-files webauthn attestation').digest()) % (2 ** 255),
                                        ec.SECP256R1())
intermediate_key = load_private(chain / 'intermediate_ca_key.pem')
intermediate = x509.load_pem_x509_certificate((chain / 'intermediate_ca_cert.pem').read_bytes())
root = x509.load_pem_x509_certificate((chain / 'root_ca_cert.pem').read_bytes())
cose_key = ES256.from_cryptography_key(credential_key.public_key())
rp_id_hash = hashlib.sha256(RP_ID.encode()).digest()


def b64(data):
    return websafe_encode(data)


def sign(key, data):
    return key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))


def attestation_certificate():
    name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, 'NO'), x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Test Files'),
                      x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Authenticator Attestation'),
                      x509.NameAttribute(NameOID.COMMON_NAME, 'Test Files Authenticator')])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(intermediate.subject)
            .public_key(attestation_key.public_key()).serial_number(0x7E57A77E5).not_valid_before(NOT_BEFORE)
            .not_valid_after(NOT_AFTER).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.UnrecognizedExtension(FIDO_AAGUID_OID, b'\x04\x10' + AAGUID), critical=False)
            .sign(intermediate_key, hashes.SHA256(), ecdsa_deterministic=True))


def client_data(kind, challenge, origin=ORIGIN):
    return CollectedClientData.create(kind, challenge, origin)


def registration(fmt, certificate):
    data = client_data(CollectedClientData.TYPE.CREATE, REGISTRATION_CHALLENGE)
    u2f = fmt == 'fido-u2f'
    credential = AttestedCredentialData.create(bytes(16) if u2f else AAGUID, CREDENTIAL_ID, cose_key)
    auth_data = AuthenticatorData.create(rp_id_hash, UP | AT if u2f else UP | UV | AT, 0, credential)
    chain_der = [certificate.public_bytes(serialization.Encoding.DER), intermediate.public_bytes(serialization.Encoding.DER)]
    if fmt == 'none':
        statement = {}
    elif fmt == 'packed-self':
        statement = {'alg': -7, 'sig': sign(credential_key, auth_data + data.hash)}
    elif fmt == 'packed':
        statement = {'alg': -7, 'sig': sign(attestation_key, auth_data + data.hash), 'x5c': chain_der}
    else:
        point = credential_key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        statement = {'sig': sign(attestation_key, b'\0' + rp_id_hash + data.hash + CREDENTIAL_ID + point), 'x5c': chain_der[:1]}
    attestation = AttestationObject.create('packed' if fmt == 'packed-self' else fmt, auth_data, statement)
    return {'id': b64(CREDENTIAL_ID), 'rawId': b64(CREDENTIAL_ID), 'type': 'public-key',
            'authenticatorAttachment': 'cross-platform', 'clientExtensionResults': {},
            'response': {'clientDataJSON': b64(data), 'attestationObject': b64(attestation), 'transports': ['usb']}}


def authentication(counter, origin=ORIGIN, corrupt=False):
    data = client_data(CollectedClientData.TYPE.GET, AUTHENTICATION_CHALLENGE, origin)
    auth_data = AuthenticatorData.create(rp_id_hash, UP | UV, counter)
    signature = bytearray(sign(credential_key, auth_data + data.hash))
    if corrupt:
        signature[-1] ^= 1
    return {'id': b64(CREDENTIAL_ID), 'rawId': b64(CREDENTIAL_ID), 'type': 'public-key',
            'authenticatorAttachment': 'cross-platform', 'clientExtensionResults': {},
            'response': {'clientDataJSON': b64(data), 'authenticatorData': b64(auth_data), 'signature': b64(bytes(signature)),
                         'userHandle': b64(b'jane')}}


class ChainVerifier(AttestationVerifier):
    def ca_lookup(self, result, auth_data):  # fido-u2f x5c holds only the leaf: anchor at the intermediate
        anchor = intermediate if len(result.trust_path) == 1 else root
        return anchor.public_bytes(serialization.Encoding.DER)


def check(files):
    server = Fido2Server(PublicKeyCredentialRpEntity(name='Test Files', id=RP_ID), verify_top_origin=reject_cross_origin)
    registration_state = {'challenge': b64(REGISTRATION_CHALLENGE), 'user_verification': None}
    verifier = ChainVerifier()
    for name, (response, expect) in files.items():
        if name.startswith('registration'):
            auth_data = server.register_complete(registration_state, response)
            attestation = AttestationObject(base64.urlsafe_b64decode(response['response']['attestationObject'] + '=='))
            data = CollectedClientData(base64.urlsafe_b64decode(response['response']['clientDataJSON'] + '=='))
            if attestation.fmt != 'none' and 'x5c' in attestation.att_stmt:
                verifier.verify_attestation(attestation, data.hash)
            assert auth_data.credential_data.public_key == cose_key, name
            continue
        state = {'challenge': b64(AUTHENTICATION_CHALLENGE), 'user_verification': None}
        try:
            server.authenticate_complete(state, [AttestedCredentialData.create(AAGUID, CREDENTIAL_ID, cose_key)], response)
            accepted = True
        except (ValueError, InvalidSignature, UntrustedAttestation):
            accepted = False
        counter = AuthenticatorData(base64.urlsafe_b64decode(response['response']['authenticatorData'] + '==')).counter
        accepted = accepted and counter > STORED_SIGN_COUNT
        assert accepted == (expect == 'valid'), name


def main():
    out.mkdir(exist_ok=True)
    certificate = attestation_certificate()
    (out / 'attestation_cert.pem').write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    files = {
        'registration_none.json': (registration('none', certificate), 'valid', 'fmt none'),
        'registration_packed_self.json': (registration('packed-self', certificate), 'valid', 'packed self attestation'),
        'registration_packed_x5c.json': (registration('packed', certificate), 'valid',
                                         'packed with x5c, chains to certificate/chain/root_ca_cert.pem'),
        'registration_fido_u2f.json': (registration('fido-u2f', certificate), 'valid',
                                       'fido-u2f, x5c is only attestation_cert.pem: anchor certificate/chain/intermediate_ca_cert.pem'),
        'authentication.json': (authentication(STORED_SIGN_COUNT + 1), 'valid', 'sign count 5'),
        'authentication_bad_signature.json': (authentication(STORED_SIGN_COUNT + 1, corrupt=True), 'broken',
                                              'last signature byte flipped'),
        'authentication_wrong_origin.json': (authentication(STORED_SIGN_COUNT + 1, origin='https://test-files.example.attacker.invalid'),
                                             'hostile', 'phishing origin, valid signature'),
        'authentication_counter_rollback.json': (authentication(STORED_SIGN_COUNT - 1), 'hostile',
                                                 'sign count 3 <= stored 4: cloned authenticator'),
    }
    check({name: (response, expect) for name, (response, expect, _) in files.items()})
    for name, (response, _, _) in files.items():
        (out / name).write_text(json.dumps(response, indent=2) + '\n')
    expected = {
        'rp': {'id': RP_ID, 'origin': ORIGIN},
        'registration_challenge': b64(REGISTRATION_CHALLENGE),
        'authentication_challenge': b64(AUTHENTICATION_CHALLENGE),
        'credential': {'id': b64(CREDENTIAL_ID), 'public_key': 'crypto/key/ec_p256_public.pem', 'aaguid': AAGUID.hex(),
                       'stored_sign_count': STORED_SIGN_COUNT},
        'attestation_trust_anchor': 'crypto/certificate/chain/root_ca_cert.pem',
        'files': {name: {'expect': expect, 'note': note} for name, (_, expect, note) in files.items()},
    }
    (out / 'expected.json').write_text(json.dumps(expected, indent=2) + '\n')


if __name__ == '__main__':
    main()
