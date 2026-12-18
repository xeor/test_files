#!/bin/sh
# OpenPGP keys, signatures and encrypted messages. All secret keys are protected with p4ssw0rd.
# Needs GnuPG 2.5: _script/container.sh crypto/openpgp
set -eu
cd "$(dirname "$0")/.."
home=$(mktemp -d)
trap 'gpgconf --homedir "$home" --kill all; rm -rf "$home"' EXIT
gpg() { command gpg --homedir "$home" --batch --yes --disable-dirmngr --pinentry-mode loopback --passphrase p4ssw0rd "$@"; }
lorem=../encrypted/_sourcefiles/lorem.txt

gpg --quick-generate-key 'Test Files Ed25519 <ed25519@test-files.example>' ed25519 sign,cert never
gpg --quick-add-key "$(gpg --list-keys --with-colons ed25519@test-files.example | awk -F: '/^fpr/ {print $10; exit}')" cv25519 encr never
gpg --quick-generate-key 'Test Files RSA 3072 <rsa3072@test-files.example>' rsa3072 sign,cert never
gpg --quick-add-key "$(gpg --list-keys --with-colons rsa3072@test-files.example | awk -F: '/^fpr/ {print $10; exit}')" rsa3072 encr never
gpg --quick-generate-key 'Test Files LibrePGP v5 Kyber768+X25519 <kyber768_x25519@test-files.example>' ed25519 sign,cert never
gpg --quick-add-key "$(gpg --list-keys --with-colons kyber768_x25519@test-files.example | awk -F: '/^fpr/ {print $10; exit}')" kyber768_cv25519 encr never
gpg --faked-system-time 20130624T000000 --quick-generate-key 'Test Files Expired <expired@test-files.example>' ed25519 default 1d

for name in ed25519 rsa3072 kyber768_x25519; do
  gpg --armor --export "$name@test-files.example" > "${name}_public.asc"
  gpg --armor --export-secret-keys "$name@test-files.example" > "${name}_secret_p4ssw0rd.asc"
done
gpg --export ed25519@test-files.example > ed25519_public.gpg
fingerprint=$(gpg --list-keys --with-colons ed25519@test-files.example | awk -F: '/^fpr/ {print $10; exit}')
sed "s/^:-----/-----/" "$home/openpgp-revocs.d/$fingerprint.rev" > ed25519_revocation.asc
gpg --armor --export expired@test-files.example > expired_public.asc

gpg --local-user ed25519@test-files.example --clearsign --output lorem_clearsigned.asc "$lorem"
gpg --local-user ed25519@test-files.example --armor --detach-sign --output lorem.txt.asc "$lorem"
gpg --local-user ed25519@test-files.example --detach-sign --output lorem.txt.sig "$lorem"
gpg --local-user rsa3072@test-files.example --sign --output lorem_signed_rsa3072.gpg "$lorem"
gpg --trust-model always --armor --recipient ed25519@test-files.example --encrypt --output lorem_encrypted_to_ed25519.asc "$lorem"
gpg --trust-model always --armor --recipient kyber768_x25519@test-files.example --encrypt --output lorem_encrypted_to_kyber768_x25519.asc "$lorem"
gpg --trust-model always --local-user rsa3072@test-files.example --recipient rsa3072@test-files.example --recipient ed25519@test-files.example \
  --armor --sign --encrypt --output lorem_signed_encrypted_two_recipients.asc "$lorem"
