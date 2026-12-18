# Passkey QR codes: FIDO CTAP 2.2 hybrid transport (caBLE v2), "FIDO:/" + digit-encoded CBOR, as shown by a desktop browser
# or OS when signing in with a passkey from a phone. Imported by barcode.py; run directly to print the payloads.
#
# CBOR map: 0 compressed P-256 public key (33 bytes), 1 QR secret (16 bytes), 2 number of known tunnel server domains,
# 3 current time (epoch seconds), 4 supports state-assisted transactions (linking), 5 request type hint "ga"/"mc",
# 6 supports non-discoverable makeCredential. Digits: 7-byte little-endian chunks as 17 decimal digits, a final partial
# chunk of 1-6 bytes as 3, 5, 8, 10, 13 or 15 digits.
#
# No desktop listens on the other side: a scanner that accepts a valid code starts the hybrid flow (Bluetooth advert,
# tunnel server) and times out. Keys and secrets are fixed and fake.
import hashlib
import struct
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CHUNK, CHUNK_DIGITS = 7, 17
PARTIAL_DIGITS = (0, 3, 5, 8, 10, 13, 15)
P256_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def cbor(value):
    """Canonical CTAP2 CBOR for int, bytes, str, bool, list and dict (keys sorted as CTAP2 requires)."""
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for info, fmt in ((24, '>B'), (25, '>H'), (26, '>I'), (27, '>Q')):
            if n < 1 << (8 * struct.calcsize(fmt)):
                return bytes([major << 5 | info]) + struct.pack(fmt, n)
        raise ValueError(f'integer too large for CBOR: {n}')
    if isinstance(value, bool):
        return b'\xf5' if value else b'\xf4'
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list):
        return head(4, len(value)) + b''.join(map(cbor, value))
    if isinstance(value, dict):
        items = sorted((cbor(k), cbor(v)) for k, v in value.items())
        items.sort(key=lambda kv: (len(kv[0]), kv[0]))
        return head(5, len(items)) + b''.join(k + v for k, v in items)
    raise TypeError(f'no CBOR encoding for {type(value).__name__}')


def to_digits(data):
    full = len(data) - len(data) % CHUNK
    out = [f'{int.from_bytes(data[i:i + CHUNK], "little"):0{CHUNK_DIGITS}d}' for i in range(0, full, CHUNK)]
    if len(data) % CHUNK:
        out.append(f'{int.from_bytes(data[full:], "little"):0{PARTIAL_DIGITS[len(data) % CHUNK]}d}')
    return ''.join(out)


def from_digits(text):
    """Inverse of to_digits; raises ValueError for a bad length, non-digits or a chunk that does not fit its bytes."""
    if text and (not text.isascii() or not text.isdigit()):
        raise ValueError('not decimal digits')
    full, rest = divmod(len(text), CHUNK_DIGITS)
    if rest not in PARTIAL_DIGITS:
        raise ValueError(f'{len(text)} digits is not a valid length')
    out = b''
    for i in range(full + (rest > 0)):
        chunk = text[i * CHUNK_DIGITS:(i + 1) * CHUNK_DIGITS]
        size = CHUNK if len(chunk) == CHUNK_DIGITS else PARTIAL_DIGITS.index(len(chunk))
        value = int(chunk)
        if value >= 1 << (8 * size):
            raise ValueError(f'chunk {chunk} does not fit {size} bytes')
        out += value.to_bytes(size, 'little')
    return out


def fido(payload, scheme='FIDO:/'):
    return scheme + to_digits(payload if isinstance(payload, bytes) else cbor(payload))


def epoch(*args):
    return int(datetime(*args, tzinfo=timezone.utc).timestamp())


private = ec.derive_private_key(int.from_bytes(hashlib.sha256(b'test_files passkey hybrid').digest(), 'big') % (2 ** 255), ec.SECP256R1())
PUBLIC_COMPRESSED = private.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
PUBLIC_UNCOMPRESSED = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
SECRET = hashlib.sha256(b'test_files qr secret').digest()[:16]
NOW = epoch(2026, 12, 18, 12)


def not_on_curve():
    """33-byte compressed key whose x has no point on P-256 (x^3 - 3x + b is not a square)."""
    x = 1
    while pow((x ** 3 - 3 * x + P256_B) % P256_P, (P256_P - 1) // 2, P256_P) == 1:
        x += 1
    return b'\x02' + x.to_bytes(32, 'big')


def base(changes=None):
    value = {0: PUBLIC_COMPRESSED, 1: SECRET, 2: 2, 3: NOW, 4: True, 5: 'ga'}
    value.update(changes or {})
    return {k: v for k, v in value.items() if v is not None}


def nested(depth):
    return b'\x81' * depth + b'\x00'


valid_map = cbor(base())
# name: (QR text, expectation, what the payload is)
PAYLOADS = {
    'fido_hybrid_get_assertion': (fido(base()), 'valid', 'sign in (ga), linking supported, 2 tunnel domains'),
    'fido_hybrid_make_credential': (fido(base({5: 'mc', 6: True})), 'valid', 'create a passkey (mc), non-discoverable supported'),
    'fido_hybrid_required_keys_only': (fido({0: PUBLIC_COMPRESSED, 1: SECRET, 2: 2}), 'valid', 'only keys 0, 1, 2'),
    'fido_hybrid_no_linking': (fido(base({4: False})), 'valid', 'state-assisted transactions (linking) not supported'),
    'fido_hybrid_unknown_key_100': (fido(base({100: 'future extension'})), 'valid', 'unknown key 100: must be ignored'),
    'fido_hybrid_unknown_request_type': (fido(base({5: 'zz'})), 'valid', 'request type hint "zz": unknown, treat as no hint'),
    'fido_hybrid_timestamp_2013': (fido(base({3: epoch(2013, 6, 24, 12)})), 'valid', 'time 2013: stale code'),
    'fido_hybrid_timestamp_2099': (fido(base({3: epoch(2099, 1, 1)})), 'valid', 'time 2099: clock skew or forged'),
    'fido_hybrid_lowercase_scheme': (fido(base(), scheme='fido:/'), 'valid', 'scheme "fido:/": URI schemes are case-insensitive'),
    'broken_fido_empty_payload': ('FIDO:/', 'broken', 'no digits'),
    'broken_fido_digit_count': (fido(base())[:-1], 'broken', 'last digit removed: invalid length'),
    'broken_fido_chunk_overflow': ('FIDO:/99999999999999999' + to_digits(valid_map)[17:], 'broken', 'first chunk above 2^56'),
    'broken_fido_non_digit': (fido(base())[:20] + 'A' + fido(base())[21:], 'broken', 'letter inside the digits'),
    'broken_fido_truncated_cbor': (fido(valid_map[:-10]), 'broken', 'CBOR map cut 10 bytes short'),
    'broken_fido_not_a_map': (fido([PUBLIC_COMPRESSED, SECRET, 2]), 'broken', 'CBOR array instead of map'),
    'broken_fido_missing_public_key': (fido(base({0: None})), 'broken', 'key 0 missing'),
    'broken_fido_public_key_not_on_curve': (fido(base({0: not_on_curve()})), 'broken', 'x has no point on P-256'),
    'broken_fido_public_key_uncompressed': (fido(base({0: PUBLIC_UNCOMPRESSED})), 'broken', '65-byte uncompressed key'),
    'broken_fido_secret_15_bytes': (fido(base({1: SECRET[:15]})), 'broken', 'QR secret 15 bytes, not 16'),
    'broken_fido_wrong_types': (fido(base({0: PUBLIC_COMPRESSED.hex(), 2: 'two'})), 'broken', 'key 0 and 2 as text strings'),
    'broken_fido_negative_domain_count': (fido(base({2: -1})), 'broken', 'tunnel domain count -1'),
    'broken_fido_domain_count_uint64_max': (fido(base({2: 2 ** 64 - 1})), 'broken', 'tunnel domain count 2^64-1'),
    'broken_fido_duplicate_key': (fido(b'\xa3' + cbor(0) + cbor(PUBLIC_COMPRESSED) + cbor(1) + cbor(SECRET) + cbor(0) + cbor(PUBLIC_COMPRESSED)),
                                  'broken', 'key 0 twice'),
    'broken_fido_non_canonical_cbor': (fido(b'\xbf' + cbor(0) + cbor(PUBLIC_COMPRESSED) + cbor(1) + cbor(SECRET) + b'\x18\x02' + b'\x02' + b'\xff'),
                                       'broken', 'indefinite-length map, key 2 as 2-byte integer'),
    'hostile_fido_nested_cbor_depth_500': (fido(b'\xa7' + valid_map[1:] + cbor(100) + nested(500)),
                                           'hostile', 'key 100 holds arrays nested 500 deep: recursive decoders'),
    'hostile_fido_large_byte_string': (fido(base({100: bytes(1200)})), 'hostile', 'key 100 holds 1200 bytes'),
}


def decoded(text):
    """What the payload decodes to, for expected.json: CBOR as hex, or the decode error."""
    scheme, _, digits = text.partition(':/')
    try:
        return {'cbor_hex': from_digits(digits).hex()}
    except ValueError as e:
        return {'digits_error': str(e)}


if __name__ == '__main__':
    for name, (text, expect, note) in PAYLOADS.items():
        print(f'{name:40} {expect:8} {len(text):5} {note}')
