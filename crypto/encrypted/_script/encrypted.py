#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pyrage", "pykeepass"]
# ///
# age, sops, KeePass and openssl enc. Password everywhere: p4ssw0rd
import subprocess
from pathlib import Path

import pyrage
from pykeepass import create_database

out = Path(__file__).resolve().parent.parent
lorem = (out / '_sourcefiles' / 'lorem.txt').read_bytes()
password = 'p4ssw0rd'

identity = pyrage.x25519.Identity.generate()
recipient = identity.to_public()
(out / 'age_identity.txt').write_text(f'# public key: {recipient}\n{identity}\n')
(out / 'age_x25519_lorem.txt.age').write_bytes(pyrage.encrypt(lorem, [recipient]))
(out / 'age_passphrase_p4ssw0rd_lorem.txt.age').write_bytes(pyrage.passphrase.encrypt(lorem, password))
armored = subprocess.run(['age', '--armor', '--recipient', str(recipient)], input=lorem, capture_output=True, check=True).stdout
(out / 'age_x25519_armored_lorem.txt.age').write_bytes(armored)

secrets = out / '_sourcefiles' / 'secrets.yaml'
secrets.write_text(
    '# Fake values\n'
    'database:\n  user: app\n  password: p4ssw0rd\n'
    'api_key: FAKE-0000-1111-2222-3333\n'
    'replicas: 3\n'
)
sops = subprocess.run(
    ['sops', 'encrypt', '--age', str(recipient), '--filename-override', 'secrets.yaml', secrets],
    capture_output=True, check=True,
).stdout
(out / 'sops_age_secrets.enc.yaml').write_bytes(sops)
sops_partial = subprocess.run(
    ['sops', 'encrypt', '--age', str(recipient), '--encrypted-regex', '^(password|api_key)$', '--filename-override', 'secrets.yaml', secrets],
    capture_output=True, check=True,
).stdout
(out / 'sops_age_encrypted_regex.enc.yaml').write_bytes(sops_partial)

for cipher in ('aes-256-cbc', 'chacha20'):
    subprocess.run(
        ['openssl', 'enc', f'-{cipher}', '-pbkdf2', '-iter', '600000', '-salt', '-pass', f'pass:{password}',
         '-in', out / '_sourcefiles' / 'lorem.txt', '-out', out / f'openssl_enc_{cipher}_pbkdf2_p4ssw0rd.bin'],
        check=True,
    )

kdbx = out / 'keepass_p4ssw0rd.kdbx'
kdbx.unlink(missing_ok=True)
database = create_database(str(kdbx), password=password)
group = database.add_group(database.root_group, 'Test Files')
database.add_entry(group, 'Example', 'jane.doe@example.com', 'FAKE-p4ssw0rd-1', url='https://example.com', notes='Fake entry')
database.add_entry(group, 'Database', 'app', 'FAKE-p4ssw0rd-2', url='postgres://db.test-files.example:5432/app')
database.add_entry(database.root_group, 'TOTP', 'jane.doe', 'FAKE-p4ssw0rd-3', otp='otpauth://totp/test_files:jane.doe?secret=JBSWY3DPEHPK3PXP&issuer=test_files')
database.save()

# Post-quantum hybrid age (ML-KEM-768 + X25519), age >= 1.3
pq_identity = out / 'age_identity_pq.txt'
pq_identity.unlink(missing_ok=True)
subprocess.run(['age-keygen', '-pq', '-o', pq_identity], check=True, capture_output=True)
pq_recipient = subprocess.run(['age-keygen', '-y', pq_identity], capture_output=True, check=True, text=True).stdout.strip()
pq = subprocess.run(['age', '--recipient', pq_recipient], input=lorem, capture_output=True, check=True).stdout
(out / 'age_mlkem768x25519_lorem.txt.age').write_bytes(pq)
