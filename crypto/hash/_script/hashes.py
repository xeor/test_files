#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["bcrypt", "argon2-cffi", "pycryptodome"]
# ///
# The password is p4ssw0rd everywhere; hashes.json maps each format to its hash.
import base64
import hashlib
import hmac
import json
import subprocess
from pathlib import Path

import bcrypt
from argon2 import PasswordHasher
from Crypto.Hash import MD4

out = Path(__file__).resolve().parent.parent
password = 'p4ssw0rd'
secret = password.encode()
salt = b'test_files_salt!'


def openssl_passwd(*options):
    return subprocess.run(['openssl', 'passwd', *options, '-salt', 'testfile', password], capture_output=True, check=True, text=True).stdout.strip()


def b64(data):
    return base64.b64encode(data).decode()


iterations = 600000
pbkdf2 = hashlib.pbkdf2_hmac('sha256', secret, salt, iterations)
scrypt = hashlib.scrypt(secret, salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
ssha_salt = salt[:8]
mysql = hashlib.sha1(hashlib.sha1(secret).digest()).hexdigest().upper()

# PostgreSQL SCRAM-SHA-256 (RFC 5802/7677)
scram_iterations = 4096
salted = hashlib.pbkdf2_hmac('sha256', secret, salt, scram_iterations)
client_key = hmac.new(salted, b'Client Key', 'sha256').digest()
server_key = hmac.new(salted, b'Server Key', 'sha256').digest()
scram = f'SCRAM-SHA-256${scram_iterations}:{b64(salt)}${b64(hashlib.sha256(client_key).digest())}:{b64(server_key)}'

hashes = {
    'md5_unsalted': hashlib.md5(secret).hexdigest(),
    'sha1_unsalted': hashlib.sha1(secret).hexdigest(),
    'sha256_unsalted': hashlib.sha256(secret).hexdigest(),
    'sha512_unsalted': hashlib.sha512(secret).hexdigest(),
    'ntlm': MD4.new(password.encode('utf-16le')).hexdigest(),
    'md5crypt': openssl_passwd('-1'),
    'apr1_apache_md5': openssl_passwd('-apr1'),
    'sha256crypt': openssl_passwd('-5'),
    'sha512crypt': openssl_passwd('-6'),
    'bcrypt_2b_cost12': bcrypt.hashpw(secret, bcrypt.gensalt(12)).decode(),
    'argon2id': PasswordHasher().hash(password, salt=salt),
    'scrypt_raw_hex': f'n=16384,r=8,p=1,salt={salt.decode()}:{scrypt.hex()}',
    'pbkdf2_sha256_django': f'pbkdf2_sha256${iterations}${salt.decode()}${b64(pbkdf2)}',
    'ldap_ssha': '{SSHA}' + b64(hashlib.sha1(secret + ssha_salt).digest() + ssha_salt),
    'ldap_sha': '{SHA}' + b64(hashlib.sha1(secret).digest()),
    'mysql_native_password': f'*{mysql}',
    'postgres_md5': 'md5' + hashlib.md5(secret + b'postgres').hexdigest(),
    'postgres_scram_sha256': scram,
}
(out / 'hashes.json').write_text(json.dumps({'password': password, 'hashes': hashes}, indent=2) + '\n')

shadow = (
    f'root:{hashes["sha512crypt"]}:15880:0:99999:7:::\n'
    'daemon:*:15880:0:99999:7:::\n'
    f'jane:{hashes["sha256crypt"]}:15880:0:99999:7:::\n'
    f'legacy:{hashes["md5crypt"]}:15880:0:99999:7:::\n'
    'locked:!$6$testfile$locked:15880:0:99999:7:::\n'
    'nopassword::15880:0:99999:7:::\n'
)
(out / 'shadow').write_text(shadow)
(out / 'passwd').write_text(
    'root:x:0:0:root:/root:/bin/bash\n'
    'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'
    'jane:x:1000:1000:Jane Doe,,,:/home/jane:/bin/bash\n'
    'legacy:x:1001:1001::/home/legacy:/bin/sh\n'
    'locked:x:1002:1002::/home/locked:/bin/bash\n'
    'nopassword:x:1003:1003::/home/nopassword:/bin/bash\n'
    'toor:x:0:0:second uid 0:/root:/bin/sh\n'
)
(out / '.htpasswd').write_text(
    f'jane:{hashes["apr1_apache_md5"]}\n'
    f'bob:{hashes["bcrypt_2b_cost12"].replace("$2b$", "$2y$", 1)}\n'
    f'legacy:{hashes["ldap_sha"]}\n'
)
(out / '.pgpass').write_text('db.test-files.example:5432:countryinfo:app:p4ssw0rd\n')
