#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography"]
# ///
# did/: DID documents for keys in crypto/key: did:web (JsonWebKey2020 P-256 + Multikey Ed25519, services), did:key
# for Ed25519 and P-256, did:jwk; hostile service endpoints and an id that does not match the DID.
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

crypto = Path(__file__).resolve().parent.parent.parent
out = crypto / 'identity' / 'did'
ED25519_PUB, P256_PUB = b'\xed\x01', b'\x80\x24'  # multicodec varints
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
CONTEXT = ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1', 'https://w3id.org/security/suites/jws-2020/v1']
DID_WEB = 'did:web:test-files.example'


def base58btc(data):
    number = int.from_bytes(data, 'big')
    text = ''
    while number:
        number, digit = divmod(number, 58)
        text = B58[digit] + text
    return 'z' + '1' * (len(data) - len(data.lstrip(b'\0'))) + text


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def public(name):
    return serialization.load_pem_public_key((crypto / 'key' / name).read_bytes())


ed = public('ed25519_public.pem')
p256 = public('ec_p256_public.pem')
assert isinstance(ed, ed25519.Ed25519PublicKey) and isinstance(p256, ec.EllipticCurvePublicKey)
ed_raw = ed.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
p256_compressed = p256.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
numbers = p256.public_numbers()
P256_JWK = {'kty': 'EC', 'crv': 'P-256', 'x': b64url(numbers.x.to_bytes(32, 'big')), 'y': b64url(numbers.y.to_bytes(32, 'big'))}
ED_MULTIBASE = base58btc(ED25519_PUB + ed_raw)
P256_MULTIBASE = base58btc(P256_PUB + p256_compressed)


def document(did, methods, **extra):
    ids = [m['id'] for m in methods]
    return {'@context': CONTEXT, 'id': did, **extra, 'verificationMethod': methods, 'authentication': ids,
            'assertionMethod': ids}


def multikey(did, fragment, multibase):
    return {'id': f'{did}#{fragment}', 'type': 'Multikey', 'controller': did, 'publicKeyMultibase': multibase}


def did_key(multibase):
    did = f'did:key:{multibase}'
    method = multikey(did, multibase, multibase)
    return document(did, [method], capabilityInvocation=[method['id']], capabilityDelegation=[method['id']])


def did_web(services):
    methods = [{'id': f'{DID_WEB}#key-p256', 'type': 'JsonWebKey2020', 'controller': DID_WEB, 'publicKeyJwk': P256_JWK},
               multikey(DID_WEB, 'key-ed25519', ED_MULTIBASE)]
    return document(DID_WEB, methods, alsoKnownAs=['https://test-files.example/'], service=services)


SERVICES = [{'id': f'{DID_WEB}#linked-domain', 'type': 'LinkedDomains', 'serviceEndpoint': 'https://test-files.example/'},
            {'id': f'{DID_WEB}#didcomm', 'type': 'DIDCommMessaging',
             'serviceEndpoint': {'uri': 'https://test-files.example/didcomm', 'accept': ['didcomm/v2']}}]
HOSTILE_SERVICES = [
    {'id': f'{DID_WEB}#metadata', 'type': 'LinkedDomains', 'serviceEndpoint': 'http://169.254.169.254/latest/meta-data/'},
    {'id': f'{DID_WEB}#local', 'type': 'DIDCommMessaging', 'serviceEndpoint': 'http://127.0.0.1:2375/containers/json'},
    {'id': f'{DID_WEB}#script', 'type': 'LinkedDomains', 'serviceEndpoint': 'javascript:alert(document.domain)'},
    {'id': f'{DID_WEB}#file', 'type': 'LinkedDomains', 'serviceEndpoint': 'file:///etc/passwd'}]


def write(name, value):
    (out / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


def main():
    out.mkdir(exist_ok=True)
    assert ED_MULTIBASE.startswith('z6Mk') and P256_MULTIBASE.startswith('zDn')
    write('did_web_test_files_example.json', did_web(SERVICES))
    write('did_key_ed25519.json', did_key(ED_MULTIBASE))
    write('did_key_p256.json', did_key(P256_MULTIBASE))
    jwk_did = 'did:jwk:' + b64url(json.dumps({**P256_JWK, 'use': 'sig'}, separators=(',', ':')).encode())
    write('did_jwk_p256.json', document(jwk_did, [{'id': f'{jwk_did}#0', 'type': 'JsonWebKey2020', 'controller': jwk_did,
                                                   'publicKeyJwk': {**P256_JWK, 'use': 'sig'}}]))
    write('did_web_hostile_service_endpoints.json', did_web(HOSTILE_SERVICES))
    mismatch = did_web(SERVICES)
    mismatch['id'] = 'did:web:attacker.test-files.example'
    write('broken_did_web_id_mismatch.json', mismatch)


if __name__ == '__main__':
    main()
