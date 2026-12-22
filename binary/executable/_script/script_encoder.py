#!/usr/bin/env python3
# Microsoft Script Encoder (screnc) format: script/hello.jse (JScript.Encode) and script/hello.vbe (VBScript.Encode) from hello.js and hello.vbs.
# Run: python3 binary/executable/_script/script_encoder.py
# Layout: #@~^ + length (base64 of uint32 LE) + encoded text + checksum (sum of the plain characters, same encoding) + ^#~@.
# DECODE[byte - 9][PICK[i % 64]] is the plain character for encoded byte `byte` at position i (tables as in Didier Stevens' decode-vbe.py).
import base64
from pathlib import Path

DECODE = [
    '576e7b', '4a4c41', '0b0b0b', '0c0c0c', '4a4c41', '0e0e0e', '0f0f0f', '101010', '111111', '121212', '131313', '141414', '151515', '161616',
    '171717', '181818', '191919', '1a1a1a', '1b1b1b', '1c1c1c', '1d1d1d', '1e1e1e', '1f1f1f', '2e2d32', '477530', '7a5221', '566029', '42715b',
    '6a5e38', '2f4933', '265c3d', '496258', '417d3a', '342935', '323665', '5b2039', '767c5c', '727a56', '437f73', '386b66', '39634e', '703345',
    '452b6b', '686862', '715159', '4f6678', '09765e', '62317d', '44644a', '23546d', '754371', '4a4c41', '7e3a60', '4a4c41', '5e7e53', '404c40',
    '774542', '4a2c27', '612a48', '5d7472', '222775', '4b3731', '6f4437', '4e794d', '3b5952', '4c2f22', '506f54', '67266a', '2a7247', '7d6a64',
    '74392d', '547b20', '2b3f7f', '2d382e', '2c774c', '30675d', '6e537e', '6b476c', '66346f', '357879', '255d74', '213043', '642326', '4d5a76',
    '525b25', '636c24', '3f482b', '7b5528', '787023', '296941', '282e34', '734c09', '59212a', '332444', '7f4e3f', '6d5077', '55093b', '535655',
    '7c7369', '3a3561', '5f6163', '654b50', '465867', '583b51', '315749', '69224f', '6c6d46', '5a4d68', '48257c', '272836', '5c4670', '3d4a6e',
    '24327a', '79412f', '373d5f', '605f4b', '514f5a', '20422c', '366557'
]
DECODE = [bytes.fromhex(entry).decode() for entry in DECODE]
PICK = [0, 1, 2, 0, 1, 2, 1, 2, 2, 1, 2, 1, 0, 2, 1, 2, 0, 2, 1, 2, 0, 0, 1, 2, 2, 1, 0, 2, 1, 2, 2, 1, 0, 0, 2, 1, 2, 1, 2, 0, 2, 0, 0, 1, 2, 0, 2, 1, 0, 2, 1, 2, 0, 0, 1, 2, 2, 0, 0, 1, 2, 0, 2, 1]
ESCAPES = {'@': '@$', '<': '@!', '>': '@*', '\n': '@&', '\r': '@#'}
UNESCAPES = {value: key for key, value in ESCAPES.items()}
PASS_THROUGH = {10, 13, 60, 62, 64}
root = Path(__file__).resolve().parent.parent / 'script'


def number(value):
    return base64.b64encode(value.to_bytes(4, 'little')).decode()[:6] + '=='


def encode(plain):
    encoder = [{}, {}, {}]
    for byte, entry in enumerate(DECODE, start=9):
        if byte not in PASS_THROUGH:
            for column, char in enumerate(entry):
                encoder[column].setdefault(char, chr(byte))
    body = []
    for index, char in enumerate(plain):
        encoded = encoder[PICK[index % 64]].get(char, char) if ord(char) < 128 else char
        body.append(ESCAPES.get(encoded, encoded))
    text = ''.join(body)
    return f'#@~^{number(len(text))}{text}{number(sum(map(ord, plain)))}^#~@'


def decode(encoded):
    assert encoded.startswith('#@~^') and encoded.endswith('^#~@'), 'missing markers'
    length = int.from_bytes(base64.b64decode(encoded[4:12]), 'little')
    text = encoded[12:12 + length]
    checksum = int.from_bytes(base64.b64decode(encoded[12 + length:20 + length]), 'little')
    plain, index, position = [], 0, 0
    while position < len(text):
        pair = text[position:position + 2]
        char = UNESCAPES.get(pair, text[position])
        position += 2 if pair in UNESCAPES else 1
        if (ord(char) == 9 or 31 < ord(char) < 128) and ord(char) not in PASS_THROUGH:
            char = DECODE[ord(char) - 9][PICK[index % 64]]
        plain.append(char)
        index += ord(char) < 128
    plain = ''.join(plain)
    assert sum(map(ord, plain)) == checksum, 'checksum mismatch'
    return plain


def main():
    for source, target in (('hello.js', 'hello.jse'), ('hello.vbs', 'hello.vbe')):
        plain = (root / source).read_bytes().decode()
        encoded = encode(plain)
        assert decode(encoded) == plain, f'{target} does not round-trip'
        (root / target).write_bytes(encoded.encode())
        print(target, encoded)


if __name__ == '__main__':
    main()
