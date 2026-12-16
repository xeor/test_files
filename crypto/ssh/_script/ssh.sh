#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

key() { # file passphrase ssh-keygen-args
  f=$1 p=$2; shift 2
  rm -f "$f" "$f.pub"
  ssh-keygen -q -C test-files@example "$@" -N "$p" -f "$f"
}

key id_ed25519 '' -t ed25519
key id_ed25519_p4ssw0rd p4ssw0rd -t ed25519
key id_ecdsa_p256 '' -t ecdsa -b 256
key id_rsa_3072 '' -t rsa -b 3072
key id_rsa_3072_pem_format '' -t rsa -b 3072 -m PEM

ssh-keygen -q -s id_ed25519 -I test-files-user -n testuser -V 20260101:21260101 id_ecdsa_p256.pub
for f in id_*.pub; do
  case $f in *-cert.pub) ;; *) cat "$f" ;; esac
done > authorized_keys
ssh-keygen -q -s id_ed25519 -I test-files-host -h -n test-files.example -V 20260101:21260101 id_rsa_3072.pub
