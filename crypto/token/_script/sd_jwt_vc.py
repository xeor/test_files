#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography>=44", "sd-jwt"]
# ///
# SD-JWT VC (RFC 9901, dc+sd-jwt): issuer ES384 (crypto/key/ec_p384), holder key binding ES256 (crypto/key/ec_p256;
# the reference verifier only accepts ES256 there), deterministic ECDSA. Issued credential with every disclosure, presentation with key binding JWT, and broken or
# hostile presentations. Valid files are verified with the sd-jwt reference library.
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from jwcrypto.jwk import JWK
from sd_jwt.verifier import SDJWTVerifier

out = Path(__file__).resolve().parent.parent
key_dir = out.parent / 'key'
ISSUED, FUTURE = 1372032000, 4102444800
ISSUER = 'https://issuer.test-files.example'
AUDIENCE, NONCE = 'https://verifier.test-files.example', 'n-0S6_WzA2Mj'


def load_private(name):
    return serialization.load_pem_private_key((key_dir / name).read_bytes(), None)


issuer_key, holder_key = load_private('ec_p384_private.pem'), load_private('ec_p256_private.pem')


def b64url(data):
    if not isinstance(data, bytes):
        data = json.dumps(data, separators=(',', ':'), ensure_ascii=False).encode()
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def jwt(header, payload, key):
    signing_input = f'{b64url(header)}.{b64url(payload)}'.encode()
    size = key.curve.key_size // 8
    digest_algorithm = hashes.SHA384() if size == 48 else hashes.SHA256()
    r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(digest_algorithm, deterministic_signing=True)))
    return signing_input.decode() + '.' + b64url(r.to_bytes(size, 'big') + s.to_bytes(size, 'big'))


def public_jwk(key):
    n, size = key.public_key().public_numbers(), key.curve.key_size // 8
    return {'kty': 'EC', 'crv': f'P-{key.curve.key_size}', 'x': b64url(n.x.to_bytes(size, 'big')),
            'y': b64url(n.y.to_bytes(size, 'big'))}


def salt(label):
    return b64url(hashlib.sha256(f'test-files sd-jwt {label}'.encode()).digest()[:16])


def disclosure(*items):
    return b64url(list(items))


def digest(value):
    return b64url(hashlib.sha256(value.encode()).digest())


CLAIMS = {'given_name': 'Jane', 'family_name': 'Doe', 'email': 'jane.doe@test-files.example', 'birthdate': '1990-01-01',
          'is_over_18': True}
ADDRESS = {'street_address': '123 Test Street', 'locality': 'Testville', 'country': 'NO'}
NATIONALITIES = ['NO', 'SE']


def issue():
    disclosures = {name: disclosure(salt(name), name, value) for name, value in {**CLAIMS, **ADDRESS}.items()}
    disclosures.update({f'nationality_{n}': disclosure(salt(f'nationality {n}'), n) for n in NATIONALITIES})
    decoy = digest(disclosure(salt('decoy'), 'decoy', 'decoy'))
    payload = {
        'iss': ISSUER, 'iat': ISSUED, 'nbf': ISSUED, 'exp': FUTURE,
        'vct': 'https://credentials.test-files.example/identity_credential',
        '_sd': sorted([digest(disclosures[n]) for n in CLAIMS] + [decoy]),
        'address': {'_sd': sorted(digest(disclosures[n]) for n in ADDRESS)},
        'nationalities': [{'...': digest(disclosures[f'nationality_{n}'])} for n in NATIONALITIES],
        '_sd_alg': 'sha-256',
        'cnf': {'jwk': public_jwk(holder_key)},
    }
    header = {'alg': 'ES384', 'typ': 'dc+sd-jwt', 'kid': 'issuer-p384'}
    return jwt(header, payload, issuer_key), disclosures


def presentation(issuer_jwt, selected, nonce=NONCE, audience=AUDIENCE, sd_hash_of=None):
    sd_jwt = issuer_jwt + '~' + ''.join(d + '~' for d in selected)
    kb = {'iat': ISSUED, 'aud': audience, 'nonce': nonce, 'sd_hash': digest(sd_hash_of or sd_jwt)}
    return sd_jwt + jwt({'alg': 'ES256', 'typ': 'kb+jwt'}, kb, holder_key)


def verify(compact, key_binding=True):
    issuer = JWK.from_json(json.dumps(public_jwk(issuer_key)))
    verifier = SDJWTVerifier(compact, lambda iss, header: issuer, AUDIENCE if key_binding else None,
                             NONCE if key_binding else None)
    return verifier.get_verified_payload()


def main():
    issuer_jwt, d = issue()
    issued = issuer_jwt + '~' + ''.join(v + '~' for v in d.values())
    selected = [d['given_name'], d['is_over_18'], d['locality'], d['nationality_NO']]
    valid = presentation(issuer_jwt, selected)
    files = {
        'sd_jwt_vc_issued_all_disclosures.sd-jwt': issued,
        'sd_jwt_vc_presentation_key_binding.sd-jwt': valid,
        # disclosure value changed after issuance: its digest is not in the payload
        'sd_jwt_vc_tampered_disclosure.sd-jwt': presentation(
            issuer_jwt, [disclosure(salt('given_name'), 'given_name', 'Admin'), d['is_over_18']]),
        # disclosure dropped after the KB-JWT was made: sd_hash no longer matches
        'sd_jwt_vc_kb_sd_hash_mismatch.sd-jwt': valid.replace(d['locality'] + '~', '', 1),
        'sd_jwt_vc_kb_wrong_nonce.sd-jwt': presentation(issuer_jwt, selected, nonce='replayed-nonce'),
        # same disclosure twice: verifiers must reject (RFC 9901 section 7.1)
        'sd_jwt_vc_attack_duplicate_disclosure.sd-jwt': presentation(issuer_jwt, [d['given_name'], d['given_name']]),
        # disclosure for a reserved claim name overriding the issuer
        'sd_jwt_vc_attack_disclosure_overrides_iss.sd-jwt': presentation(
            issuer_jwt, [disclosure(salt('iss'), 'iss', 'https://attacker.test-files.example')]),
    }
    for name, value in files.items():
        (out / name).write_text(value + '\n')
    assert verify(issued, key_binding=False)['given_name'] == 'Jane'
    payload = verify(valid)
    assert payload['given_name'] == 'Jane' and 'family_name' not in payload and payload['address'] == {'locality': 'Testville'}
    for name in ('sd_jwt_vc_kb_sd_hash_mismatch.sd-jwt', 'sd_jwt_vc_kb_wrong_nonce.sd-jwt',
                 'sd_jwt_vc_attack_duplicate_disclosure.sd-jwt'):
        try:
            verify(files[name])
        except ValueError:
            continue
        raise AssertionError(f'{name} verified')
    # Unreferenced disclosures: RFC 9901 says reject; the reference library drops them silently, never applies them.
    assert verify(files['sd_jwt_vc_tampered_disclosure.sd-jwt']).get('given_name') is None
    assert verify(files['sd_jwt_vc_attack_disclosure_overrides_iss.sd-jwt'])['iss'] == ISSUER


if __name__ == '__main__':
    main()
