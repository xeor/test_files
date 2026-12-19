#!/usr/bin/env python3
# otp/expected.json: RFC 4226 HOTP and RFC 6238 TOTP test vectors (checked against the RFC tables), and the codes of the
# image/barcode/qr/auth otpauth secret at 2013-06-24T00:00:00Z.
import base64
import hashlib
import hmac
import json
import struct
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'otp'
RFC_SECRETS = {'SHA1': b'12345678901234567890', 'SHA256': b'12345678901234567890123456789012',
               'SHA512': b'1234567890123456789012345678901234567890123456789012345678901234'}
RFC4226 = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489']
RFC6238 = {59: ('94287082', '46119246', '90693936'), 1111111109: ('07081804', '68084774', '25091201'),
           1111111111: ('14050471', '67062674', '99943326'), 1234567890: ('89005924', '91819424', '93441116'),
           2000000000: ('69279037', '90698825', '38618901'), 20000000000: ('65353130', '77737706', '47863826')}
SECRET = 'JBSWY3DPEHPK3PXP'
TIME = 1372032000


def hotp(secret, counter, digits=6, algorithm='SHA1'):
    digest = hmac.new(secret, struct.pack('>Q', counter), getattr(hashlib, algorithm.lower())).digest()
    offset = digest[-1] & 0x0F
    return str((struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)


def b32(secret):
    return base64.b32encode(secret).decode().rstrip('=')


def main():
    sha1 = RFC_SECRETS['SHA1']
    rfc4226 = {'secret_ascii': sha1.decode(), 'secret_base32': b32(sha1), 'digits': 6, 'algorithm': 'SHA1',
               'hotp': {str(c): hotp(sha1, c) for c in range(10)}}
    assert list(rfc4226['hotp'].values()) == RFC4226
    rfc6238 = []
    for time, codes in RFC6238.items():
        for algorithm, code in zip(RFC_SECRETS, codes):
            value = hotp(RFC_SECRETS[algorithm], time // 30, 8, algorithm)
            assert value == code, (time, algorithm)
            rfc6238.append({'time': time, 'period': 30, 'digits': 8, 'algorithm': algorithm,
                            'secret_ascii': RFC_SECRETS[algorithm].decode(), 'secret_base32': b32(RFC_SECRETS[algorithm]),
                            'totp': value})
    secret = base64.b32decode(SECRET)
    test_files = {'secret_base32': SECRET, 'time': TIME, 'source': 'image/barcode/qr/auth/otpauth_*.png', 'codes': [
        {'type': 'totp', 'algorithm': 'SHA1', 'digits': 6, 'period': 30, 'code': hotp(secret, TIME // 30)},
        {'type': 'totp', 'algorithm': 'SHA256', 'digits': 8, 'period': 60, 'code': hotp(secret, TIME // 60, 8, 'SHA256')},
        {'type': 'totp', 'algorithm': 'SHA512', 'digits': 6, 'period': 30, 'code': hotp(secret, TIME // 30, 6, 'SHA512')},
        {'type': 'hotp', 'algorithm': 'SHA1', 'digits': 6, 'counter': 42, 'code': hotp(secret, 42)}]}
    out.mkdir(exist_ok=True)
    (out / 'expected.json').write_text(json.dumps({'rfc4226': rfc4226, 'rfc6238': rfc6238, 'test_files': test_files},
                                                  indent=2) + '\n')


if __name__ == '__main__':
    main()
