#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["pyjks"]
# ///
# crypto/certificate/chain leaf key + certificate in keystore formats. Password p4ssw0rd unless the name says otherwise.
# PKCS#12 (openssl >= 3.4 on PATH): legacy RC2-40/3DES, AES-256 + PBMAC1, no MAC and no encryption, empty password.
# Encrypted PKCS#8: scrypt, PBES1 SHA1-3DES, DER. Java: JKS (key entry + trusted CA), JKS truststore.
# PKCS#11 URIs (RFC 7512).
import subprocess
from pathlib import Path

import jks

out = Path(__file__).resolve().parent.parent
chain = out.parent / 'certificate' / 'chain'
key, cert = chain / 'leaf_key.pem', chain / 'leaf_cert.pem'
PASSWORD = 'p4ssw0rd'


def openssl(*args):
    result = subprocess.run(['openssl', *map(str, args)], capture_output=True)
    if result.returncode:
        raise RuntimeError(f'openssl {args[:2]} failed: {result.stderr.decode()}')
    return result.stdout


def pkcs12():
    export = ['pkcs12', '-export', '-inkey', key, '-in', cert, '-certfile', chain / 'intermediate_ca_cert.pem',
              '-name', 'leaf']
    openssl(*export, '-legacy', '-passout', f'pass:{PASSWORD}', '-out', out / 'leaf_legacy_rc2_40_3des_p4ssw0rd.p12')
    openssl(*export, '-keypbe', 'AES-256-CBC', '-certpbe', 'AES-256-CBC', '-pbmac1_pbkdf2', '-passout',
            f'pass:{PASSWORD}', '-out', out / 'leaf_aes256_pbmac1_p4ssw0rd.p12')
    openssl(*export, '-keypbe', 'NONE', '-certpbe', 'NONE', '-nomac', '-passout', 'pass:',
            '-out', out / 'leaf_no_mac_no_encryption.p12')
    openssl(*export, '-passout', 'pass:', '-out', out / 'leaf_empty_password.p12')
    for name, password in (('leaf_legacy_rc2_40_3des_p4ssw0rd.p12', PASSWORD), ('leaf_aes256_pbmac1_p4ssw0rd.p12', PASSWORD),
                           ('leaf_no_mac_no_encryption.p12', ''), ('leaf_empty_password.p12', '')):
        extra = ['-legacy'] if 'legacy' in name else []
        assert b'BEGIN PRIVATE KEY' in openssl('pkcs12', '-in', out / name, '-nodes', '-passin', f'pass:{password}', *extra)


def pkcs8():
    openssl('pkcs8', '-topk8', '-scrypt', '-in', key, '-passout', f'pass:{PASSWORD}', '-out', out / 'leaf_key_pkcs8_scrypt_p4ssw0rd.pem')
    openssl('pkcs8', '-topk8', '-v1', 'PBE-SHA1-3DES', '-in', key, '-passout', f'pass:{PASSWORD}',
            '-out', out / 'leaf_key_pkcs8_pbes1_sha1_3des_p4ssw0rd.pem')
    openssl('pkcs8', '-topk8', '-v2', 'aes-256-cbc', '-v2prf', 'hmacWithSHA512', '-in', key, '-outform', 'DER',
            '-passout', f'pass:{PASSWORD}', '-out', out / 'leaf_key_pkcs8_aes256_p4ssw0rd.der')
    for name in ('leaf_key_pkcs8_scrypt_p4ssw0rd.pem', 'leaf_key_pkcs8_pbes1_sha1_3des_p4ssw0rd.pem', 'leaf_key_pkcs8_aes256_p4ssw0rd.der'):
        openssl('pkey', '-in', out / name, '-passin', f'pass:{PASSWORD}', '-noout')


def java():
    key_der = openssl('pkcs8', '-topk8', '-nocrypt', '-in', key, '-outform', 'DER')
    cert_der = openssl('x509', '-in', cert, '-outform', 'DER')
    chain_der = [openssl('x509', '-in', chain / n, '-outform', 'DER') for n in ('intermediate_ca_cert.pem', 'root_ca_cert.pem')]
    entry = jks.PrivateKeyEntry.new('leaf', [cert_der, *chain_der], key_der, 'pkcs8')
    entry.encrypt(PASSWORD)
    root = jks.TrustedCertEntry.new('test-files-root', chain_der[1])
    jks.KeyStore.new('jks', [entry, root]).save(str(out / 'leaf_p4ssw0rd.jks'), PASSWORD)
    assert jks.KeyStore.load(str(out / 'leaf_p4ssw0rd.jks'), PASSWORD).private_keys['leaf'].pkey_pkcs8 == key_der
    trust = jks.KeyStore.new('jks', [jks.TrustedCertEntry.new('test-files-root', chain_der[1]),
                                     jks.TrustedCertEntry.new('test-files-intermediate', chain_der[0])])
    trust.save(str(out / 'truststore_changeit.jks'), 'changeit')


def pkcs11_uris():
    (out / 'pkcs11_uris.txt').write_text('''# RFC 7512 PKCS#11 URIs
pkcs11:token=test-files;object=leaf;type=private
pkcs11:token=test-files;object=leaf;type=cert
pkcs11:model=SoftHSM%20v2;manufacturer=SoftHSM%20project;serial=7e57f11e5;token=test-files;id=%01%02;object=leaf;type=private?pin-value=1234
pkcs11:token=test-files;object=leaf;type=private?module-path=/usr/lib/softhsm/libsofthsm2.so&pin-source=file:/run/secrets/pin
pkcs11:slot-id=0;object=My%20Key%20%E2%9C%93;type=secret-key
pkcs11:
''')


def main():
    pkcs12()
    pkcs8()
    java()
    pkcs11_uris()


if __name__ == '__main__':
    main()
