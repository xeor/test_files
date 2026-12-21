#!/usr/bin/env python3
# VeraCrypt volumes holding fat12_128KiB.img, built from the published volume format (AES-256-XTS), checked with cryptsetup tcryptDump.
# Runs in _script/Containerfile: _script/container.sh disk_image python3 _script/veracrypt.py
#   veracrypt_aes_sha512_p4ssw0rd_fat12.hc         PBKDF2-HMAC-SHA512, 500000 iterations (VeraCrypt default)
#   veracrypt_aes_sha256_pim1_p4ssw0rd_fat12.hc    PBKDF2-HMAC-SHA256, PIM 1 (16000 iterations)
#   veracrypt_hidden_outer_p4ssw0rd_hidden_h1dd3n.hc   outer volume (p4ssw0rd) and a hidden volume (h1dd3n) at the end of its data area
# Salts, master keys and fill bytes come from SHA-256 of fixed labels, so output is stable. Results in veracrypt_expected.json.
import hashlib
import json
import struct
import subprocess
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

out = Path(__file__).resolve().parent.parent
FAT = (out / 'fat12_128KiB.img').read_bytes()
SECTOR = 512
HEADER_AREA = 65536
DATA_OFFSET = 2 * HEADER_AREA


def fill(label, size):
    blocks = (hashlib.sha256(f'test-files veracrypt {label} {n}'.encode()).digest() for n in range((size + 31) // 32))
    return b''.join(blocks)[:size]


def xts(key, tweak, data, encrypt=True):
    cipher = Cipher(algorithms.AES(key), modes.XTS(tweak.to_bytes(16, 'little')))
    worker = cipher.encryptor() if encrypt else cipher.decryptor()
    return worker.update(data) + worker.finalize()


def header(label, password, prf, iterations, master_key, volume_size, data_offset, hidden_size):
    keys = master_key.ljust(256, b'\0')
    fields = (b'VERA' + struct.pack('>HHI', 5, 0x010B, zlib.crc32(keys)) + bytes(16)
              + struct.pack('>QQQQII', hidden_size, volume_size, data_offset, volume_size, 0, SECTOR) + bytes(120))
    plain = fields + struct.pack('>I', zlib.crc32(fields)) + keys
    assert len(plain) == 448
    salt = fill(f'{label} salt', 64)
    header_key = hashlib.pbkdf2_hmac(prf, password, salt, iterations, 64)
    return salt + xts(header_key, 0, plain)


def encrypt_data(master_key, data_offset, data):
    return b''.join(xts(master_key, (data_offset + n) // SECTOR, data[n:n + SECTOR]) for n in range(0, len(data), SECTOR))


def volume(name, password, prf, iterations, data_size, hidden=None):
    total = DATA_OFFSET + data_size + DATA_OFFSET
    image = bytearray(fill(f'{name} fill', total))
    master_key = fill(f'{name} master key', 64)
    plain = FAT + fill(f'{name} free space', data_size - len(FAT))
    image[DATA_OFFSET:DATA_OFFSET + data_size] = encrypt_data(master_key, DATA_OFFSET, plain)
    for position, kind in ((0, 'primary'), (total - DATA_OFFSET, 'backup')):
        image[position:position + SECTOR] = header(f'{name} {kind}', password, prf, iterations, master_key, data_size, DATA_OFFSET, 0)
    if hidden:
        hidden_password, hidden_size = hidden
        hidden_key = fill(f'{name} hidden master key', 64)
        hidden_offset = DATA_OFFSET + data_size - hidden_size
        hidden_plain = FAT + bytes(hidden_size - len(FAT))
        image[hidden_offset:hidden_offset + hidden_size] = encrypt_data(hidden_key, hidden_offset, hidden_plain)
        for position, kind in ((HEADER_AREA, 'hidden primary'), (total - HEADER_AREA, 'hidden backup')):
            image[position:position + SECTOR] = header(f'{name} {kind}', hidden_password, prf, iterations, hidden_key, hidden_size,
                                                       hidden_offset, hidden_size)
    (out / name).write_bytes(image)
    return master_key


def dump(name, password, *options):
    result = subprocess.run(['cryptsetup', 'tcryptDump', '--veracrypt', *options, str(out / name)], input=password, capture_output=True)
    lines = [line.decode() for line in result.stdout.splitlines() + result.stderr.splitlines() if line.strip()]
    return {'options': ' '.join(options), 'exit code': result.returncode,
            'output': [line for line in lines if not line.startswith('Enter passphrase')]}


if __name__ == '__main__':
    volumes = [
        ('veracrypt_aes_sha512_p4ssw0rd_fat12.hc', b'p4ssw0rd', 'sha512', 500000, 128 * 1024, None, ()),
        ('veracrypt_aes_sha256_pim1_p4ssw0rd_fat12.hc', b'p4ssw0rd', 'sha256', 15000 + 1 * 1000, 128 * 1024, None, ('--veracrypt-pim', '1')),
        ('veracrypt_hidden_outer_p4ssw0rd_hidden_h1dd3n.hc', b'p4ssw0rd', 'sha512', 500000, 512 * 1024, (b'h1dd3n', 128 * 1024), ()),
    ]
    results = {}
    for name, password, prf, iterations, data_size, hidden, pim in volumes:
        volume(name, password, prf, iterations, data_size, hidden)
        checks = [dump(name, password, *pim), dump(name, password, *pim, '--tcrypt-backup'), dump(name, b'wrong', *pim)]
        if hidden:
            checks += [dump(name, hidden[0], *pim, '--tcrypt-hidden'), dump(name, hidden[0], *pim, '--tcrypt-hidden', '--tcrypt-backup')]
        results[name] = checks
    version = subprocess.run(['cryptsetup', '--version'], capture_output=True, text=True).stdout.strip()
    (out / 'veracrypt_expected.json').write_text(json.dumps({'checker': version, 'results': results}, indent=1) + '\n')
    print(json.dumps(results, indent=1))
