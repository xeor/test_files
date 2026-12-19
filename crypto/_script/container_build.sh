#!/bin/sh
# Run: _script/container.sh crypto
# signature/: minisign and signify signatures of the release artefact, signify-signed SHA256 (OpenBSD style),
#   gpg clearsigned SHA256SUMS and detached .asc (rsa3072); the tampered artefact must fail each.
# ssh/: PuTTY PPK v2 and v3 (plain and p4ssw0rd). keystore/: JCEKS, BKS, keytool PKCS#12 from the chain/ leaf.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
export GNUPGHOME="$tmp/gnupg"
trap 'gpgconf --kill all; rm -rf "$tmp"' EXIT
must_fail() { if "$@" >/dev/null 2>&1; then echo "verified after tampering: $*" >&2; exit 1; fi; }
artifact=test-files-1.0.0.tar.gz
tampered=test-files-1.0.0_tampered.tar.gz

### signature/
cd signature
cp "$tampered" "$tmp/$artifact"

rm -f minisign.key minisign.pub "$artifact.minisig"
minisign -G -W -p minisign.pub -s minisign.key >/dev/null
minisign -S -s minisign.key -m "$artifact" -x "$artifact.minisig" -c 'test-files release' -t 'test-files-1.0.0 signed by test_files' >/dev/null
minisign -V -p minisign.pub -m "$artifact" -x "$artifact.minisig" >/dev/null
must_fail minisign -V -p minisign.pub -m "$tmp/$artifact" -x "$artifact.minisig"

rm -f signify.pub signify.sec "$artifact.signify.sig" SHA256 SHA256.sig
signify-openbsd -G -n -c 'test-files signify key' -p signify.pub -s signify.sec
signify-openbsd -S -s signify.sec -m "$artifact" -x "$artifact.signify.sig"
signify-openbsd -V -q -p signify.pub -m "$artifact" -x "$artifact.signify.sig"
must_fail signify-openbsd -V -q -p signify.pub -m "$tmp/$artifact" -x "$artifact.signify.sig"
sha256sum --tag "$artifact" > SHA256
signify-openbsd -S -e -s signify.sec -m SHA256 -x SHA256.sig
signify-openbsd -C -q -p signify.pub -x SHA256.sig "$artifact"
rm SHA256

mkdir -m 700 "$GNUPGHOME"
printf 'batch\nyes\npinentry-mode loopback\npassphrase p4ssw0rd\n' > "$GNUPGHOME/gpg.conf"
gpg --quiet --import ../openpgp/rsa3072_secret_p4ssw0rd.asc
gpg --quiet --local-user rsa3072@test-files.example --clearsign --output SHA256SUMS.asc SHA256SUMS
gpg --quiet --local-user rsa3072@test-files.example --armor --detach-sign --output "$artifact.asc" "$artifact"
gpg --quiet --verify SHA256SUMS.asc 2>/dev/null
gpg --quiet --verify "$artifact.asc" "$artifact" 2>/dev/null
must_fail gpg --verify "$artifact.asc" "$tmp/$artifact"

### ssh/
cd ../ssh
printf 'p4ssw0rd\n' > "$tmp/pass"
puttygen id_ed25519 -O private -o id_ed25519_ppk_v3.ppk --new-passphrase /dev/null
puttygen id_ed25519 -O private -o id_ed25519_ppk_v3_argon2id_p4ssw0rd.ppk --new-passphrase "$tmp/pass"
puttygen id_rsa_3072 -O private -o id_rsa_3072_ppk_v2.ppk --ppk-param version=2 --new-passphrase /dev/null
puttygen id_rsa_3072 -O private -o id_rsa_3072_ppk_v2_p4ssw0rd.ppk --ppk-param version=2 --new-passphrase "$tmp/pass"
same_key() { [ "$(puttygen "$1" ${3:-} -L | cut -d' ' -f2)" = "$(cut -d' ' -f2 "$2")" ]; }
same_key id_ed25519_ppk_v3.ppk id_ed25519.pub
same_key id_rsa_3072_ppk_v2.ppk id_rsa_3072.pub
same_key id_ed25519_ppk_v3_argon2id_p4ssw0rd.ppk id_ed25519.pub "--old-passphrase $tmp/pass"
same_key id_rsa_3072_ppk_v2_p4ssw0rd.ppk id_rsa_3072.pub "--old-passphrase $tmp/pass"
grep -q '^Key-Derivation: Argon2id' id_ed25519_ppk_v3_argon2id_p4ssw0rd.ppk
grep -q '^PuTTY-User-Key-File-2:' id_rsa_3072_ppk_v2.ppk

### keystore/
cd ../keystore
bc=$(ls /usr/share/java/bcprov*.jar | head -1)
rm -f leaf_p4ssw0rd.jceks leaf_p4ssw0rd.bks leaf_keytool_p4ssw0rd.p12
src="-srckeystore ../certificate/chain/leaf_p4ssw0rd.p12 -srcstoretype PKCS12 -srcstorepass p4ssw0rd -noprompt"
keytool -importkeystore $src -destkeystore leaf_p4ssw0rd.jceks -deststoretype JCEKS -deststorepass p4ssw0rd >/dev/null 2>&1
keytool -importkeystore $src -destkeystore leaf_keytool_p4ssw0rd.p12 -deststoretype PKCS12 -deststorepass p4ssw0rd >/dev/null 2>&1
keytool -importkeystore $src -destkeystore leaf_p4ssw0rd.bks -deststoretype BKS -deststorepass p4ssw0rd \
  -providerpath "$bc" -provider org.bouncycastle.jce.provider.BouncyCastleProvider >/dev/null 2>&1
keytool -list -keystore leaf_p4ssw0rd.jceks -storetype JCEKS -storepass p4ssw0rd | grep -q PrivateKeyEntry
keytool -list -keystore leaf_keytool_p4ssw0rd.p12 -storetype PKCS12 -storepass p4ssw0rd | grep -q PrivateKeyEntry
keytool -list -keystore leaf_p4ssw0rd.bks -storetype BKS -storepass p4ssw0rd -providerpath "$bc" \
  -provider org.bouncycastle.jce.provider.BouncyCastleProvider | grep -q PrivateKeyEntry
