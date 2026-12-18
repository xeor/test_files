#!/bin/sh
# Clearsigns web/site/.well-known/security.txt with crypto/openpgp/ed25519_secret_p4ssw0rd.asc.
# Run: _script/container.sh crypto/openpgp sh /work/web/_script/security_txt_signed.sh
set -eu
cd "$(dirname "$0")/../site/.well-known"
home=$(mktemp -d)
trap 'gpgconf --homedir "$home" --kill all; rm -rf "$home"' EXIT
gpg() { command gpg --homedir "$home" --batch --yes --pinentry-mode loopback --passphrase p4ssw0rd "$@"; }
gpg --import ../../../crypto/openpgp/ed25519_secret_p4ssw0rd.asc
gpg --faked-system-time 20130624T120000! --local-user ed25519@test-files.example --clearsign \
  --output security_signed.txt security.txt
