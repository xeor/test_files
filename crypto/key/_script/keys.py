#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["cryptography"]
# ///
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

out = Path(__file__).resolve().parent.parent
password = b'p4ssw0rd'
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER
PKCS8 = serialization.PrivateFormat.PKCS8
SPKI = serialization.PublicFormat.SubjectPublicKeyInfo
plain = serialization.NoEncryption()

keys = {
    'rsa_1024': rsa.generate_private_key(65537, 1024),
    'rsa_2048': rsa.generate_private_key(65537, 2048),
    'rsa_4096': rsa.generate_private_key(65537, 4096),
    'ec_p256': ec.generate_private_key(ec.SECP256R1()),
    'ec_p384': ec.generate_private_key(ec.SECP384R1()),
    'ec_p521': ec.generate_private_key(ec.SECP521R1()),
    'ec_secp256k1': ec.generate_private_key(ec.SECP256K1()),
    'ed25519': ed25519.Ed25519PrivateKey.generate(),
    'ed448': ed448.Ed448PrivateKey.generate(),
}

for name, key in keys.items():
    (out / f'{name}_private.pem').write_bytes(key.private_bytes(PEM, PKCS8, plain))
    (out / f'{name}_public.pem').write_bytes(key.public_key().public_bytes(PEM, SPKI))

rsa_2048 = keys['rsa_2048']
(out / 'rsa_2048_private.der').write_bytes(rsa_2048.private_bytes(DER, PKCS8, plain))
(out / 'rsa_2048_public.der').write_bytes(rsa_2048.public_key().public_bytes(DER, SPKI))
(out / 'rsa_2048_private_pkcs1.pem').write_bytes(
    rsa_2048.private_bytes(PEM, serialization.PrivateFormat.TraditionalOpenSSL, plain)
)
(out / 'rsa_2048_private_aes256_p4ssw0rd.pem').write_bytes(
    rsa_2048.private_bytes(PEM, PKCS8, serialization.BestAvailableEncryption(password))
)
(out / 'ec_p256_private_sec1.pem').write_bytes(
    keys['ec_p256'].private_bytes(PEM, serialization.PrivateFormat.TraditionalOpenSSL, plain)
)

# Post-quantum (FIPS 203/204/205), needs OpenSSL >= 3.5
for algorithm in ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024', 'SLH-DSA-SHA2-128s'):
    name = algorithm.lower().replace('-', '_')
    private = out / f'{name}_private.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', algorithm, '-out', private], check=True)
    subprocess.run(['openssl', 'pkey', '-in', private, '-pubout', '-out', out / f'{name}_public.pem'], check=True)
