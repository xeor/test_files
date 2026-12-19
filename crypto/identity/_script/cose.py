#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cbor2<6", "cryptography>=44", "pycose"]  # pycose needs cbor2 lists, 6.x decodes tuples
# ///
# cose/: COSE keys (RFC 9052) from crypto/key (EC2 P-256 public/private, OKP Ed25519, symmetric, key set) and CWTs
# (RFC 8392) signed with them: ES256 (deterministic), EdDSA, HMAC 256/256 MAC0; expired, tampered payload, alg only in
# the unprotected header. All signatures are checked with pycose.
import hashlib
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from pycose.keys import CoseKey
from pycose.messages import Mac0Message, Sign1Message

crypto = Path(__file__).resolve().parent.parent.parent
out = crypto / 'identity' / 'cose'
KTY, KEY_KID, KEY_ALG, CRV, X, Y, D, K = 1, 2, 3, -1, -2, -3, -4, -1  # COSE_Key labels
ALG, KID = 1, 4  # header labels
OKP, EC2, SYMMETRIC = 1, 2, 4
ES256, EDDSA, HMAC256 = -7, -8, 5
P256, ED25519 = 1, 6
ISS, SUB, AUD, EXP, NBF, IAT, CTI = 1, 2, 3, 4, 5, 6, 7
CWT_TAG, SIGN1_TAG, MAC0_TAG = 61, 18, 17
IAT_TIME = 1372032000
CLAIMS = {ISS: 'https://issuer.test-files.example', SUB: 'jane', AUD: 'https://api.test-files.example', IAT: IAT_TIME,
          NBF: IAT_TIME, EXP: 2000000000, CTI: hashlib.sha256(b'test-files cwt').digest()[:16]}
HMAC_KEY = hashlib.sha256(b'test-files cose hmac key').digest()


def private(name):
    return serialization.load_pem_private_key((crypto / 'key' / name).read_bytes(), None)


p256 = private('ec_p256_private.pem')
ed = private('ed25519_private.pem')
numbers = p256.private_numbers()
P256_KEY = {KTY: EC2, KEY_KID: b'p256', KEY_ALG: ES256, CRV: P256, X: numbers.public_numbers.x.to_bytes(32, 'big'),
            Y: numbers.public_numbers.y.to_bytes(32, 'big')}
ED_KEY = {KTY: OKP, KEY_KID: b'ed25519', KEY_ALG: EDDSA, CRV: ED25519,
          X: ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)}
SYMMETRIC_KEY = {KTY: SYMMETRIC, KEY_KID: b'hmac', KEY_ALG: HMAC256, K: HMAC_KEY}


def sign(alg, payload, protected, external=b''):
    to_sign = cbor2.dumps(['Signature1', protected, external, payload])
    if alg == ES256:
        r, s = decode_dss_signature(p256.sign(to_sign, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
        return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    return ed.sign(to_sign)


def sign1(alg, kid, claims, unprotected_alg=False):
    protected = b'' if unprotected_alg else cbor2.dumps({ALG: alg})
    unprotected = {KID: kid, **({ALG: alg} if unprotected_alg else {})}
    payload = cbor2.dumps(claims)
    return [protected, unprotected, payload, sign(alg, payload, protected)]


def mac0(claims):
    protected, payload = cbor2.dumps({ALG: HMAC256}), cbor2.dumps(claims)
    mac = hmac.HMAC(HMAC_KEY, hashes.SHA256())
    mac.update(cbor2.dumps(['MAC0', protected, b'', payload]))
    return [protected, {KID: b'hmac'}, payload, mac.finalize()]


def cwt(tag, message):
    return cbor2.dumps(cbor2.CBORTag(CWT_TAG, cbor2.CBORTag(tag, message)))


def verify(data, key, mac=False):
    message = (Mac0Message if mac else Sign1Message).decode(cbor2.dumps(cbor2.loads(data).value))
    message.key = CoseKey.from_dict(key)
    return message.verify_tag() if mac else message.verify_signature()


def main():
    out.mkdir(exist_ok=True)
    private_p256 = {**P256_KEY, D: numbers.private_value.to_bytes(32, 'big')}
    keys = {'cose_key_ec2_p256_public.cbor': P256_KEY, 'cose_key_ec2_p256_private.cbor': private_p256,
            'cose_key_okp_ed25519_public.cbor': ED_KEY, 'cose_key_symmetric_hmac256.cbor': SYMMETRIC_KEY}
    for name, key in keys.items():
        (out / name).write_bytes(cbor2.dumps(key))
    (out / 'cose_keyset_public.cbor').write_bytes(cbor2.dumps([P256_KEY, ED_KEY]))

    expired = {**CLAIMS, EXP: IAT_TIME + 3600}
    tampered = sign1(ES256, b'p256', CLAIMS)
    tampered[2] = cbor2.dumps({**CLAIMS, SUB: 'admin'})
    files = {'cwt_es256.cwt': (cwt(SIGN1_TAG, sign1(ES256, b'p256', CLAIMS)), P256_KEY, True),
             'cwt_eddsa.cwt': (cwt(SIGN1_TAG, sign1(EDDSA, b'ed25519', CLAIMS)), ED_KEY, True),
             'cwt_hmac256_mac0.cwt': (cwt(MAC0_TAG, mac0(CLAIMS)), SYMMETRIC_KEY, True),
             'cwt_es256_expired.cwt': (cwt(SIGN1_TAG, sign1(ES256, b'p256', expired)), P256_KEY, True),
             'cwt_es256_tampered_payload.cwt': (cwt(SIGN1_TAG, tampered), P256_KEY, False),
             'cwt_es256_alg_unprotected.cwt': (cwt(SIGN1_TAG, sign1(ES256, b'p256', CLAIMS, unprotected_alg=True)), P256_KEY, True)}
    for name, (data, key, valid) in files.items():
        assert verify(data, key, mac='mac0' in name) == valid, name
        (out / name).write_bytes(data)


if __name__ == '__main__':
    main()
