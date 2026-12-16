#!/bin/sh
# usage: gpg_symmetric.sh [cipher ...]   (default: aes256)
set -eu
cd "$(dirname "$0")/.."
home=$(mktemp -d)
trap 'gpgconf --homedir "$home" --kill all; rm -rf "$home"' EXIT
for cipher in ${*:-aes256}; do
  gpg --homedir "$home" --batch --yes --pinentry-mode loopback --passphrase p4ssw0rd \
    --symmetric --cipher-algo "$cipher" \
    --output "gpg_symmetric_${cipher}_p4ssw0rd.gpg" _sourcefiles/lorem.txt
done
